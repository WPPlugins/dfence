<?php
/**
 * Instant attack alerts (Pro).
 *
 * A short-window evaluator (driven by a 5-minute cron) counts
 * block/challenge/rate-limit decisions in the event log. When blocks
 * or challenges cross the configured threshold, one email is sent and
 * then suppressed for at least 15 minutes (transient throttle), so an
 * ongoing attack produces a steady trickle of updates rather than a
 * mail flood. All thresholds are admin-configurable and clamped;
 * without a valid recipient the evaluator is a no-op.
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

use Dfence\Licensing\EntitlementService;
use Dfence\Support\Clock;

final class AttackAlertEvaluator {

	public const SETTING_ENABLED    = 'alerts_enabled';
	public const SETTING_WINDOW     = 'alerts_window_minutes';
	public const SETTING_BLOCKS     = 'alerts_blocks_threshold';
	public const SETTING_CHALLENGES = 'alerts_challenges_threshold';

	private const THROTTLE_KEY = 'dfence_alert_last';
	private const THROTTLE_SEC = 900;

	/** @var callable(string, string, string): bool */
	private $mailer;

	/**
	 * @param null|callable(string, string, string): bool $mailer
	 */
	public function __construct(
		private readonly EventRepository $events,
		private readonly EntitlementService $entitlements,
		private readonly Clock $clock,
		?callable $mailer = null,
	) {
		$this->mailer = $mailer ?? static function ( string $to, string $subject, string $body ): bool {
			if ( ! function_exists( 'wp_mail' ) ) {
				return false;
			}
			return (bool) wp_mail( $to, $subject, $body ); // phpcs:ignore WordPress.WP.AlternativeFunctions.wp_mail_wp_mail -- attack alert to the admin.
		};
	}

	/**
	 * @param array<string, mixed> $settings
	 * @return array{sent: bool, reason: string}
	 */
	public function evaluate( array $settings ): array {
		if ( ! $this->entitlements->can( 'analytics.alerts' ) ) {
			return [ 'sent' => false, 'reason' => 'pro_only' ];
		}
		if ( empty( $settings[ self::SETTING_ENABLED ] ) ) {
			return [ 'sent' => false, 'reason' => 'disabled' ];
		}

		$windowMinutes = $this->clampInt( $settings[ self::SETTING_WINDOW ] ?? 5, 1, 60, 5 );
		$blockLimit    = $this->clampInt( $settings[ self::SETTING_BLOCKS ] ?? 25, 1, 100000, 25 );
		$challengeLimit = $this->clampInt( $settings[ self::SETTING_CHALLENGES ] ?? 50, 1, 100000, 50 );

		$now  = $this->clock->now();
		$from = gmdate( 'Y-m-d H:i:s', $now - ( $windowMinutes * 60 ) ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC window start.
		$to   = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC window end.
		$counts = $this->events->spikeCounts( $from, $to );

		$tripped = ( $counts['blocks'] >= $blockLimit ) || ( $counts['challenges'] >= $challengeLimit );
		if ( ! $tripped ) {
			return [ 'sent' => false, 'reason' => 'below_threshold' ];
		}

		$last = function_exists( 'get_transient' ) ? (int) get_transient( self::THROTTLE_KEY ) : 0;
		if ( $last > 0 && ( $now - $last ) < self::THROTTLE_SEC ) {
			return [ 'sent' => false, 'reason' => 'throttled' ];
		}

		$recipient = $this->recipient( $settings );
		if ( '' === $recipient ) {
			return [ 'sent' => false, 'reason' => 'no_recipient' ];
		}

		$subject = 'Dfence attack alert — threshold reached';
		$lines   = [
			'Dfence recorded unusually high enforcement activity in the last '
				. $windowMinutes . ' minute(s) (UTC):',
			'',
			'Blocked: ' . $counts['blocks'] . ' (threshold ' . $blockLimit . ')',
			'Challenged: ' . $counts['challenges'] . ' (threshold ' . $challengeLimit . ')',
			'Rate limited: ' . $counts['rate_limits'],
			'Temporarily restricted: ' . $counts['restricted'],
			'',
		];
		if ( [] !== $counts['top_paths'] ) {
			$lines[] = 'Top targeted paths in the window:';
			foreach ( $counts['top_paths'] as $row ) {
				$lines[] = ' - ' . $row['n'] . '× ' . $row['path'];
			}
			$lines[] = '';
		}
		$lines[] = 'Review the event log: ' . ( function_exists( 'admin_url' ) ? admin_url( 'admin.php?page=dfence-events' ) : 'wp-admin' );
		$lines[] = 'Further alerts are suppressed for at least 15 minutes.';
		$lines[] = 'Generated from stored Dfence events only.';

		$sent = (bool) ( $this->mailer )( $recipient, $subject, implode( "\n", $lines ) );
		if ( function_exists( 'set_transient' ) ) {
			set_transient( self::THROTTLE_KEY, $now, self::THROTTLE_SEC );
		}

		return [ 'sent' => $sent, 'reason' => $sent ? 'sent' : 'mail_failed' ];
	}

	/** @param array<string, mixed> $settings */
	private function recipient( array $settings ): string {
		$to = isset( $settings['report_recipient'] ) && is_string( $settings['report_recipient'] ) && '' !== trim( $settings['report_recipient'] )
			? trim( $settings['report_recipient'] )
			: 'admin';
		if ( 'admin' === $to ) {
			$to = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'admin_email' ) : '';
		}
		return ( '' !== $to && false !== filter_var( $to, FILTER_VALIDATE_EMAIL ) ) ? $to : '';
	}

	/** @param mixed $value */
	private function clampInt( $value, int $min, int $max, int $default ): int {
		$n = is_numeric( $value ) ? (int) $value : $default;
		return max( $min, min( $max, $n ) );
	}
}
