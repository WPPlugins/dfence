<?php
/**
 * Plugin bootstrap: single entry point, hooks-only loading.
 *
 * @package Dfence\Core
 */

declare(strict_types=1);

namespace Dfence\Core;

use Dfence\Admin\AdminMenu;
use Dfence\Admin\RulesPage;
use Dfence\Challenge\ChallengeController;
use Dfence\Firewall\RequestPipeline;
use Dfence\Http\RequestFactory;

final class Plugin {

	private static ?Plugin $instance = null;

	private bool $booted = false;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function boot(): void {
		if ( $this->booted ) {
			return;
		}
		$this->booted = true;

		// Lifecycle hooks must be registered at top level (skill guidance).
		register_activation_hook( DFENCE_FILE, [ Lifecycle::class, 'activate' ] );
		register_deactivation_hook( DFENCE_FILE, [ Lifecycle::class, 'deactivate' ] );

		$bootstrap = new Bootstrap();

		// Second factor (Free) and hardening toggles (Pro). Both are
		// WordPress-level: they must register before the login/admin
		// flow runs, independent of the request pipeline.
		$bootstrap->twoFactor()->register();
		$bootstrap->hardening()->register();

		// Uninstall cleanup. Freemius conflicts with uninstall.php
		// (it owns the uninstall hook and rejects plugin zips that
		// contain it), so the same cleanup runs from its
		// after_uninstall event. uninstall.php remains for the .org
		// build where Freemius is not driving the uninstall.
		if ( function_exists( 'dfence_fs' ) ) {
			$fs = dfence_fs();
			if ( is_object( $fs ) && method_exists( $fs, 'add_action' ) ) {
				$fs->add_action( 'after_uninstall', [ \Dfence\Core\Uninstaller::class, 'run' ] );
			}
		}

		// WordPress uninstall-hook registration (0.8.1 live finding):
		// the Freemius after_uninstall callback above cannot fire in a
		// standard uninstall because WP/Freemius never load our file
		// in that request before do_action — data survived every
		// delete flow. Registering our own WP uninstall hook on
		// `deactivated_plugin` (fires after Freemius' deactivation-time
		// registration, so ours lands last in the option) guarantees
		// the callback slot; WP then includes our main file during
		// uninstall, boot re-registers after_uninstall, and
		// Uninstaller::runChained() invokes Freemius' handler first
		// (current_filter is uninstall_{file} there), then cleans up.
		add_action(
			'deactivated_plugin',
			static function ( string $plugin ): void {
				if ( plugin_basename( $plugin ) === plugin_basename( DFENCE_FILE ) ) {
					register_uninstall_hook( DFENCE_FILE, [ \Dfence\Core\Uninstaller::class, 'runChained' ] );
				}
			}
		);
		// Also register at boot (covers activation-then-delete without
		// an intervening deactivation request in exotic flows); the
		// deactivated_plugin handler above re-registers last anyway.
		register_uninstall_hook( DFENCE_FILE, [ \Dfence\Core\Uninstaller::class, 'runChained' ] );

		// Schema upgrade check (M9 smoke finding): installs predating a
		// SCHEMA_VERSION bump must gain new tables/columns without
		// reactivation. Cheap option read; dbDelta is idempotent.
		add_action( 'plugins_loaded', static function (): void {
			$current = function_exists( 'get_option' ) ? get_option( 'dfence_schema_version', 0 ) : 0;
			if ( (int) $current < Lifecycle::SCHEMA_VERSION && Lifecycle::install_schema() && function_exists( 'update_option' ) ) {
				update_option( 'dfence_schema_version', Lifecycle::SCHEMA_VERSION, false );
			}
		}, 1 );

		// Observer + policy + enforcement tail (M1–M4): decisions logged
		// with trace; enforcement fires only outside monitor/safe mode
		// and never on wp-admin/admin-ajax (lockout safeguard). Default
		// install mode is monitor — nothing blocks by surprise.
		$pipeline = new RequestPipeline(
			$bootstrap->eventLogger(),
			$bootstrap->policyEngine(),
			$bootstrap->ruleRepository(),
			$bootstrap->responseEmitter(),
			$bootstrap->detectorRunner(),
			$bootstrap->riskScorer(),
			$bootstrap->restrictionsRepository()
		);
		add_action( 'plugins_loaded', static function () use ( $pipeline ): void {
			$pipeline->observe( RequestFactory::fromGlobals() );
		}, 5 );

		// Re-arm the cron events if they were lost (migration, cron reset).
		// Activation schedules them once; an existing install that lost
		// an event otherwise never cleans up / reports again.
		add_action( 'plugins_loaded', static function () use ( $bootstrap ): void {
			if ( ! function_exists( 'wp_next_scheduled' ) || ! function_exists( 'wp_schedule_event' ) ) {
				return;
			}
			if ( ! wp_next_scheduled( 'dfence_cleanup_buckets' ) ) {
				wp_schedule_event( time(), 'hourly', 'dfence_cleanup_buckets' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
			}
			// Only armed once the admin opts in (Guideline 7); cleared
			// below if the setting is off, including after opt-out.
			$optedIn = ! empty( $bootstrap->settings()['report_opt_in'] );
			if ( $optedIn && ! wp_next_scheduled( 'dfence_daily_report' ) ) {
				$tomorrow = strtotime( 'tomorrow 08:00 UTC' );
				wp_schedule_event( false !== $tomorrow ? $tomorrow : time() + 3600, 'daily', 'dfence_daily_report' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
			} elseif ( ! $optedIn && wp_next_scheduled( 'dfence_daily_report' ) && function_exists( 'wp_clear_scheduled_hook' ) ) {
				wp_clear_scheduled_hook( 'dfence_daily_report' );
			}
			if ( ! wp_next_scheduled( 'dfence_attack_alerts' ) ) {
				wp_schedule_event( time() + 300, 'dfence_5min', 'dfence_attack_alerts' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
			}
			if ( ! wp_next_scheduled( 'dfence_file_scan' ) ) {
				$scanAt = strtotime( 'tomorrow 03:37 UTC' );
				wp_schedule_event( false !== $scanAt ? $scanAt : time() + 3600, 'daily', 'dfence_file_scan' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
			}
		}, 2 );

		// Hourly cleanup (M4 buckets + M8 retention + M9 restrictions).
		add_action( 'dfence_cleanup_buckets', static function () use ( $bootstrap ): void {
			$now = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron epoch.
			$storage = $bootstrap->rateLimiter()->storage();
			if ( method_exists( $storage, 'pruneExpired' ) ) {
				$storage->pruneExpired( $now );
			}
			$bootstrap->eventRetentionManager()->purgeOnce();
			$bootstrap->restrictionsRepository()->purgeExpired( $now );
			$bootstrap->aggregateRollup()->run();
		} );

		// Daily email report (Pro): previous UTC day's summary.
		add_action( 'dfence_daily_report', static function () use ( $bootstrap ): void {
			$bootstrap->reportMailer()->sendDaily( $bootstrap->settings() );
		} );

		// 5-minute interval used by the attack-alerts evaluator.
		add_filter(
			'cron_schedules',
			static function ( array $schedules ): array {
				$schedules['dfence_5min'] = [ 'interval' => 300, 'display' => 'Dfence every 5 minutes' ];
				return $schedules;
			}
		);

		// Instant attack alerts (Pro): threshold check + throttled mail.
		add_action( 'dfence_attack_alerts', static function () use ( $bootstrap ): void {
			( new \Dfence\Logging\AttackAlertEvaluator(
				$bootstrap->eventRepository(),
				$bootstrap->entitlements(),
				$bootstrap->clock()
			) )->evaluate( $bootstrap->settings() );
		} );

		// File-integrity scan: daily checksum sweep.
		add_action( 'dfence_file_scan', static function () use ( $bootstrap ): void {
			$bootstrap->fileIntegrityScanner()->runScheduled();
		} );

		// Manual scan trigger (Settings button).
		$bootstrap->fileIntegrityScanner()->register();

		// Challenge verification endpoint (M5): anonymous + logged-in.
		// Safety comes from HMAC + host binding + one-time state +
		// attempt caps + PoW inside ChallengeManager, not login state.
		// Endpoint volume is bounded by the rate limiter in M6 wiring.
		$challengeHandler = static function () use ( $bootstrap ): void {
			( new ChallengeController(
				$bootstrap->challengeManager(),
				null,
				null,
				$bootstrap->captchaVerifier(),
				$bootstrap->captchaSecret()
			) )->handle();
		};
		add_action( 'admin_post_dfence_challenge_verify', $challengeHandler );
		add_action( 'admin_post_nopriv_dfence_challenge_verify', $challengeHandler );

		if ( is_admin() ) {
			// Top-level Dfence shell (M9): Dashboard · Events ·
			// Rules · IPs · Settings under one sidebar menu.
			$dashboard = new AdminMenu( $bootstrap, $bootstrap->eventRepository() );
			$rulesPage = new RulesPage( $bootstrap, $bootstrap->ruleRepository() );
			$eventsPage = new \Dfence\Admin\EventsPage( $bootstrap, $bootstrap->eventRepository() );
			$ipsPage    = new \Dfence\Admin\IpsPage( $bootstrap, $bootstrap->restrictionsRepository() );
			$settingsPage = new \Dfence\Admin\SettingsPage( $bootstrap );

			$shell = new \Dfence\Admin\AdminShell( $bootstrap, $dashboard, $rulesPage, $eventsPage, $ipsPage, $settingsPage );
			add_action( 'admin_menu', [ $shell, 'register' ] );

			add_action( 'admin_post_dfence_emergency', [ $dashboard, 'handleEmergencyPost' ] );
			add_action( 'admin_post_dfence_rules', static function () use ( $bootstrap ): void {
				$bootstrap->rulesController()->handle();
			} );
			add_action( 'admin_post_dfence_events_export', [ $eventsPage, 'handleExport' ] );
			$ipsPage->register();
			$settingsPage->register();

			// Design tokens stylesheet, Dfence screens only.
			// Chart.js (vendored, no CDN) only on the Dashboard screen.
			add_action( 'admin_enqueue_scripts', static function ( string $hook ): void {
				$spHooks = [
					'toplevel_page_dfence',
					'dfence_page_dfence',
					'dfence_page_dfence-events',
					'dfence_page_dfence-rules',
					'dfence_page_dfence-ips',
					'dfence_page_dfence-settings',
					'tools_page_dfence',
					'tools_page_dfence-rules',
				];
				if ( ! in_array( $hook, $spHooks, true ) ) {
					return;
				}
				wp_enqueue_style(
					'dfence-admin',
					plugins_url( 'assets/css/dfence-admin.css', DFENCE_FILE ),
					[],
					DFENCE_VERSION
				);
				if ( 'toplevel_page_dfence' === $hook || 'dfence_page_dfence' === $hook || 'tools_page_dfence' === $hook ) {
					wp_enqueue_script(
						'dfence-chartjs',
						plugins_url( 'assets/js/chart.umd.min.js', DFENCE_FILE ),
						[],
						'4.4.7',
						true
					);
					wp_enqueue_script(
						'dfence-dashboard',
						plugins_url( 'assets/js/dfence-dashboard.js', DFENCE_FILE ),
						[ 'dfence-chartjs' ],
						DFENCE_VERSION,
						true
					);
				}
			} );
		}
	}
}
