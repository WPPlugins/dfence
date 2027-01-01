<?php
/**
 * Top-level Dfence admin shell (UI-UX §1).
 * One sidebar entry, five submenus: Dashboard · Events · Rules ·
 * IPs · Settings. All pages share the posture bar. Slugs preserved
 * from the M1/M7 Tools placement (dfence, dfence-rules)
 * so existing bookmarks keep working; Freemius account UI attaches
 * under the same slug.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;

final class AdminShell {

	public const SLUG_DASHBOARD = 'dfence';
	public const SLUG_EVENTS    = 'dfence-events';
	public const SLUG_RULES     = 'dfence-rules';
	public const SLUG_IPS       = 'dfence-ips';
	public const SLUG_SETTINGS  = 'dfence-settings';

	/**
	 * Bare submenu for Freemius to override during activation mode.
	 * The SDK's override_submenu_action() needs an existing item at
	 * this slug under the `dfence` parent; post-activation FS
	 * embeds Account/Pricing as `dfence-account-*`.
	 */
	public const SLUG_ACCOUNT   = 'dfence-account';

	public function __construct(
		private readonly Bootstrap $bootstrap,
		private readonly AdminMenu $dashboard,
		private readonly RulesPage $rules,
		private readonly EventsPage $events,
		private readonly IpsPage $ips,
		private readonly SettingsPage $settings,
	) {}

	public function register(): void {
		add_menu_page(
			__( 'Dfence', 'dfence' ),
			__( 'Dfence', 'dfence' ),
			'manage_options',
			self::SLUG_DASHBOARD,
			[ $this->dashboard, 'render' ],
			'dashicons-shield-alt',
			66
		);

		add_submenu_page( self::SLUG_DASHBOARD, __( 'Dashboard', 'dfence' ), __( 'Dashboard', 'dfence' ), 'manage_options', self::SLUG_DASHBOARD, [ $this->dashboard, 'render' ] );
		add_submenu_page( self::SLUG_DASHBOARD, __( 'Events', 'dfence' ), __( 'Events', 'dfence' ), 'manage_options', self::SLUG_EVENTS, [ $this->events, 'render' ] );
		add_submenu_page( self::SLUG_DASHBOARD, __( 'Smart Rules', 'dfence' ), __( 'Smart Rules', 'dfence' ), 'manage_options', self::SLUG_RULES, [ $this->rules, 'render' ] );
		add_submenu_page( self::SLUG_DASHBOARD, __( 'IP Management', 'dfence' ), __( 'IP Management', 'dfence' ), 'manage_options', self::SLUG_IPS, [ $this->ips, 'render' ] );
		add_submenu_page( self::SLUG_DASHBOARD, __( 'Settings', 'dfence' ), __( 'Settings', 'dfence' ), 'manage_options', self::SLUG_SETTINGS, [ $this->settings, 'render' ] );
		// Freemius hook point (see SLUG_ACCOUNT). During activation the
		// SDK replaces this callback with its connect page; afterwards
		// this trampoline forwards to the real account page.
		// Only registered when the SDK is present (premium build): in
		// the .org build there is no SDK, so an Account item would be
		// a dead-end notice — the menu simply omits it there.
		$fs = function_exists( 'dfence_fs' ) ? dfence_fs() : null;
		if ( null !== $fs ) {
			add_submenu_page( self::SLUG_DASHBOARD, __( 'Account', 'dfence' ), __( 'Account', 'dfence' ), 'manage_options', self::SLUG_ACCOUNT, [ $this, 'renderAccountTrampoline' ] );
			// The registered-site forward MUST happen before any output:
			// the render callback runs after the admin template has sent
			// headers, so wp_safe_redirect() there fails ("headers already
			// sent") and leaves a blank page (fixed M18, browser-proven).
			add_action( 'admin_init', [ $this, 'maybeRedirectAccountTrampoline' ] );
			// Pricing-page trial discoverability (M19). Freemius only
			// renders the trial offer when its internal trial-promotion
			// notice is active, which requires the install to be older
			// than 24h and a cooling-off window between promotions. That
			// hides a configured 14-day Pro trial from fresh installs
			// indefinitely, so opt into the promotion context on the
			// pricing page itself (the SDK reads ?trial=true). No-op
			// elsewhere; the SDK re-checks trial eligibility
			// (has_trial_plan, is_registered, is_paying_or_trial,
			// is_trial_utilized) server-side before starting anything.
			add_action( 'load-dfence_page_dfence-account-pricing', [ $this, 'maybePromoteTrialFromPricing' ] );
		}
	}

	/**
	 * Early forward for registered sites (see register()). Runs on
	 * admin_init — before the page template emits anything — so the
	 * redirect always succeeds. No-ops for every other page/context.
	 */
	public function maybeRedirectAccountTrampoline(): void {
		if ( ! isset( $_GET['page'] ) || self::SLUG_ACCOUNT !== sanitize_key( wp_unslash( $_GET['page'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only routing check; capability enforced by the menu registration.
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$fs = function_exists( 'dfence_fs' ) ? dfence_fs() : null;
		if ( is_object( $fs ) && method_exists( $fs, 'is_registered' ) && $fs->is_registered() ) {
			wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG_ACCOUNT . '-account' ) );
			exit;
		}
	}

	/**
	 * Jump straight to the trial-pricing variant on the pricing page
	 * when a trial plan exists and the visitor is not already paying
	 * or trialling. Uses the SDK's public has_trial_plan() (the same
	 * predicate _add_trial_notice() gates on) so the promotion only
	 * appears where a trial is actually startable.
	 */
	public function maybePromoteTrialFromPricing(): void {
		if ( isset( $_GET['trial'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- presence check only; the SDK re-validates eligibility on start.
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$fs = function_exists( 'dfence_fs' ) ? dfence_fs() : null;
		if ( ! is_object( $fs ) || ! method_exists( $fs, 'has_trial_plan' ) || ! $fs->has_trial_plan() ) {
			return;
		}
		if ( method_exists( $fs, 'is_paying_or_trial' ) && $fs->is_paying_or_trial() ) {
			return;
		}
		wp_safe_redirect( add_query_arg( 'trial', 'true', admin_url( 'admin.php?page=' . self::SLUG_ACCOUNT . '-pricing' ) ) );
		exit;
	}

	/**
	 * Fallback when FS has not overridden this slug.
	 *
	 * FS only overrides during activation mode. On a site that already
	 * opted in (pending_activation) its menu code path never runs, so
	 * this slug stays ours forever. In that state we render FS's own
	 * connect page directly (its public `_connect_page_render`, which
	 * is also what computes the account URL) instead of a dead notice.
	 */
	public function renderAccountTrampoline(): void {
		// Registered sites are forwarded on admin_init
		// (maybeRedirectAccountTrampoline); by render time headers are
		// already sent, so never redirect from here — fall through to
		// the connect page render below as a safety net.
		$fs = function_exists( 'dfence_fs' ) ? dfence_fs() : null;
		if ( is_object( $fs ) && method_exists( $fs, '_connect_page_render' ) ) {
			$fs->_connect_page_render(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- FS template owns its output/escaping.
			return;
		}
		echo '<div class="wrap sp-admin"><div class="notice notice-info"><p>'
			. esc_html__( 'Connect Dfence to Freemius from the Plugins screen (Activate License) or the opt-in notice to manage your plan, license and trial.', 'dfence' )
			. '</p></div></div>';
	}

	/** Wrap a page render with skip link + posture bar (UI-UX §1). */
	public function wrap( callable $renderInner ): void {
		echo '<a class="skip-link screen-reader-text" href="#sp-main">' . esc_html__( 'Skip to Dfence content', 'dfence' ) . '</a>';
		( new PostureBar( $this->bootstrap ) )->render();
		echo '<main id="sp-main" class="sp-main">';
		$renderInner();
		echo '</main>';
	}
}
