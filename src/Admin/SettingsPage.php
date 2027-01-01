<?php
/**
 * Settings page (UI-UX §5, M9): grouped by consequence.
 * Mode controls stay on the Dashboard (posture bar is the recovery
 * path); Settings owns retention, trusted proxies, and diagnostics.
 * Every write: capability + nonce + validation + edition clamps.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;
use Dfence\Firewall\TrustedProxyResolver;
use Dfence\Licensing\Limits;
use Dfence\RateLimit\ProfileValidator;

// Note: changes here (retention/proxies) affect decisions, so the
// policy version is bumped after every successful save.

final class SettingsPage {

	public function __construct(
		private readonly Bootstrap $bootstrap,
	) {}

	/**
	 * shadcn Card open: <section class="sp-card"> with header (title +
	 * description) and content wrapper. Pair with cardClose().
	 * $span is a grid span class (sp-col-6, sp-col-12, …) or ''.
	 */
	private function cardOpen( string $title, string $description, string $span = '' ): void {
		echo '<section class="sp-card' . ( '' !== $span ? ' ' . esc_attr( $span ) : '' ) . '">';
		echo '<div class="sp-card-header">';
		echo '<h2 class="sp-card-title">' . esc_html( $title ) . '</h2>';
		echo '<p class="sp-card-description">' . esc_html( $description ) . '</p>';
		echo '</div>';
		echo '<div class="sp-card-content">';
	}

	private function cardClose(): void {
		echo '</div></section>';
	}

	public function register(): void {
		add_action( 'admin_post_dfence_settings', [ $this, 'handlePost' ] );
	}

	public function render(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}
		$settings   = $this->bootstrap->settings();
		$retention  = $this->bootstrap->eventRetentionManager();
		$ceiling    = $this->bootstrap->entitlements()->limit( 'retention.events_days_max' );
		$diag      = $this->diagnostics();

		echo '<div class="wrap sp-admin"><div class="sp-shell">';
		echo '<a class="skip-link screen-reader-text" href="#sp-main">' . esc_html__( 'Skip to Dfence content', 'dfence' ) . '</a>';
		( new PostureBar( $this->bootstrap ) )->render();
		echo '<main id="sp-main" class="sp-main">';
		echo '<div class="sp-page-head"><div><h1>' . esc_html__( 'Settings', 'dfence' ) . '</h1></div></div>';

		$this->renderNotices();

		echo '<div class="sp-grid">';

		// Card sections (shadcn Card anatomy) on the 12-col grid: each
		// group of related options gets its own card. Form fields,
		// nonces and handlers are unchanged — only grouping/widths moved.
		$this->cardOpen( __( 'Retention & privacy', 'dfence' ), __( 'How long events are kept, and what is stored with them.', 'dfence' ), 'sp-col-6' );
		if ( Limits::isUnlimited( $ceiling ) ) {
			echo '<p>' . esc_html( sprintf(
				/* translators: %d: effective days. */
				__( 'Events are kept for %d days. Your edition has no retention limit; very long windows grow the database — 180 days or less is recommended.', 'dfence' ),
				$retention->effectiveDays()
			) ) . '</p>';
		} else {
			echo '<p>' . esc_html( sprintf(
				/* translators: 1: effective days, 2: edition ceiling days. */
				__( 'Events are kept for %1$d days (your edition allows up to %2$d). Expired events are purged in batches by the hourly cleanup — never during a request.', 'dfence' ),
				$retention->effectiveDays(),
				(int) $ceiling
			) ) . '</p>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<div class="sp-field"><label for="sp-retention">' . esc_html__( 'Keep events (days)', 'dfence' ) . '</label>';
		echo '<input id="sp-retention" name="sp_retention_days" type="number" min="1"'
			. ( Limits::isUnlimited( $ceiling ) ? '' : ' max="' . esc_attr( (string) (int) $ceiling ) . '"' )
			. ' value="' . esc_attr( (string) $retention->effectiveDays() ) . '"></div>';
		echo '<p><button class="button" type="submit">' . esc_html__( 'Save retention', 'dfence' ) . '</button></p>';
		echo '</form>';
		echo '<p class="sp-card-description">' . esc_html__( 'Query values, cookies, auth headers, and tokens are never logged in any edition.', 'dfence' ) . '</p>';
		$rawIpAllowed = $this->bootstrap->entitlements()->can( 'privacy.store_raw_ip' );
		if ( $rawIpAllowed ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			wp_nonce_field( 'dfence_settings' );
			echo '<input type="hidden" name="action" value="dfence_settings">';
			echo '<input type="hidden" name="sp_section" value="privacy">';
			echo '<label class="sp-check"><input type="checkbox" name="sp_store_raw_ip" value="1" ' . checked( ! empty( $settings['store_raw_ip'] ), true, false ) . '> '
				. '<span class="sp-check-text"><span>' . esc_html__( 'Store raw client IPs in events', 'dfence' ) . '</span>'
				. '<span class="sp-check-hint">' . esc_html__( 'Off by default — client IPs are hashed unless enabled', 'dfence' ) . '</span></span></label>';
			echo '<p><button class="button" type="submit">' . esc_html__( 'Save privacy', 'dfence' ) . '</button></p>';
			echo '</form>';
		}
		$this->cardClose();

		$captchaOn = $this->bootstrap->entitlements()->can( 'challenge.captcha' );
		if ( $captchaOn ) {
			$this->cardOpen( __( 'Challenges & CAPTCHA', 'dfence' ), __( 'How visitors prove they are browsers. Proof-of-work is always available; CAPTCHA adds provider widgets.', 'dfence' ), 'sp-col-6' );
			echo '<p class="sp-card-description" style="margin-bottom:12px">' . esc_html__( 'Optional per-rule check on the challenge page. The secret key is stored server-side only and never rendered or logged. Leave the keys empty to use proof-of-work only.', 'dfence' ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			wp_nonce_field( 'dfence_settings' );
			echo '<input type="hidden" name="action" value="dfence_settings">';
			echo '<input type="hidden" name="sp_section" value="captcha">';
			echo '<div class="sp-field"><label for="sp-captcha-provider">' . esc_html__( 'Provider', 'dfence' ) . '</label>';
			echo '<select id="sp-captcha-provider" name="sp_captcha_provider">';
			foreach ( [ 'turnstile' => __( 'Cloudflare Turnstile', 'dfence' ), 'recaptcha' => __( 'Google reCAPTCHA', 'dfence' ), 'hcaptcha' => __( 'hCaptcha', 'dfence' ) ] as $value => $label ) {
				echo '<option value="' . esc_attr( $value ) . '"' . selected( (string) ( $settings['captcha_provider'] ?? 'turnstile' ), $value, false ) . '>' . esc_html( $label ) . '</option>';
			}
			echo '</select></div>';
			echo '<div class="sp-field"><label for="sp-captcha-site">' . esc_html__( 'Site key (public)', 'dfence' ) . '</label>';
			echo '<input id="sp-captcha-site" name="sp_captcha_site_key" type="text" value="' . esc_attr( (string) ( $settings['captcha_site_key'] ?? '' ) ) . '" autocomplete="off"></div>';
			echo '<div class="sp-field"><label for="sp-captcha-secret">' . esc_html__( 'Secret key (server-only)', 'dfence' ) . '</label>';
			echo '<input id="sp-captcha-secret" name="sp_captcha_secret" type="password" value="" placeholder="' . esc_attr__( 'leave blank to keep existing', 'dfence' ) . '" autocomplete="new-password"></div>';
			echo '<p><button class="button" type="submit">' . esc_html__( 'Save CAPTCHA', 'dfence' ) . '</button></p>';
			echo '</form>';
			$this->cardClose();
		}

		$this->cardOpen( __( 'Network & proxies', 'dfence' ), __( 'Forwarded client headers are honored only from peers you trust.', 'dfence' ), 'sp-col-12' );
		echo '<p class="sp-card-description" style="margin-bottom:12px">' . esc_html__( 'Forwarded headers (X-Forwarded-For, X-Real-IP) are honored ONLY from these peers. One IP or CIDR per line. Leave empty unless you run a reverse proxy you control.', 'dfence' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<input type="hidden" name="sp_section" value="proxies">';
		echo '<div class="sp-field"><label for="sp-proxies">' . esc_html__( 'Trusted proxy IPs / CIDRs', 'dfence' ) . '</label>';
		echo '<textarea id="sp-proxies" name="sp_trusted_proxies" rows="5" cols="60" class="large-text code" placeholder="10.0.0.0/8">' . esc_textarea( implode( "\n", (array) ( $settings['trusted_proxies'] ?? [] ) ) ) . '</textarea></div>';
		$crawlerOn = ! empty( $settings['crawler_verification'] );
		echo '<label class="sp-check"><input type="checkbox" name="sp_crawler_verification" value="1"' . checked( $crawlerOn, true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Verify claimed crawlers with DNS', 'dfence' ) . '</span>'
			. '<span class="sp-check-hint">' . esc_html__( 'Off by default: no DNS traffic. When enabled, looks up the visitor IP in DNS (PTR, then forward confirmation) so Googlebot/Bingbot claims can be checked; claimed crawlers are otherwise treated as unverified.', 'dfence' ) . '</span></span></label>';
		echo '<p><button class="button" type="submit">' . esc_html__( 'Save proxies', 'dfence' ) . '</button></p>';
		echo '</form>';
		$this->cardClose();

		$this->cardOpen( __( 'Rate limiting', 'dfence' ), __( 'Built-in endpoint profiles always apply. Custom profiles override them on matching paths.', 'dfence' ), 'sp-col-12' );
		$profiles = isset( $settings['rate_profiles'] ) && is_array( $settings['rate_profiles'] ) ? $settings['rate_profiles'] : [];
		$cap      = $this->bootstrap->entitlements()->limit( 'ratelimit.profiles_max' );
		echo '<p class="sp-card-description" style="margin-bottom:12px">' . esc_html(
			Limits::isUnlimited( $cap )
				? sprintf(
					/* translators: %d: used count. */
					__( '%d custom profiles used. Your edition has no profile limit. Built-in endpoint profiles always apply; a matching custom profile takes precedence.', 'dfence' ),
					count( $profiles )
				)
				: sprintf(
					/* translators: 1: used count, 2: edition cap. */
					__( '%1$d of %2$d custom profiles used. Built-in endpoint profiles always apply; a matching custom profile takes precedence.', 'dfence' ),
					count( $profiles ),
					(int) $cap
				)
		) . '</p>';

		if ( [] === $profiles ) {
			echo '<p>' . esc_html__( 'No custom profiles yet.', 'dfence' ) . '</p>';
		} else {
			echo '<table class="widefat striped"><thead><tr>';
			foreach ( [ 'Name', 'Path', 'Match', 'Capacity', 'Refill/s', 'TTL', 'On failure', 'Action' ] as $heading ) {
				echo '<th scope="col">' . esc_html( $heading ) . '</th>';
			}
			echo '</tr></thead><tbody>';
			foreach ( $profiles as $index => $profile ) {
				if ( ! is_array( $profile ) ) {
					continue;
				}
				echo '<tr>';
				echo '<td><code>' . esc_html( (string) ( $profile['name'] ?? '' ) ) . '</code></td>';
				echo '<td><code>' . esc_html( (string) ( $profile['path'] ?? '' ) ) . '</code></td>';
				echo '<td>' . esc_html( (string) ( $profile['match'] ?? 'prefix' ) ) . '</td>';
				echo '<td>' . esc_html( (string) ( $profile['capacity'] ?? '' ) ) . '</td>';
				echo '<td>' . esc_html( (string) ( $profile['refill_per_second'] ?? '' ) ) . '</td>';
				echo '<td>' . esc_html( (string) ( $profile['ttl_seconds'] ?? 300 ) ) . 's</td>';
				echo '<td>' . esc_html( ! empty( $profile['fail_open'] ) ? __( 'Fail open', 'dfence' ) : __( 'Fail closed', 'dfence' ) ) . '</td>';
				echo '<td>';
				echo '<a class="button" href="' . esc_url( wp_nonce_url( add_query_arg( 'sp_edit_profile', (string) ( $profile['name'] ?? '' ), admin_url( 'admin.php?page=dfence-settings' ) ), 'dfence_view' ) ) . '">' . esc_html__( 'Edit', 'dfence' ) . '</a> ';
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline" onsubmit="return confirm(' . esc_attr( (string) wp_json_encode( __( 'Delete this profile?', 'dfence' ) ) ) . ')">';
				wp_nonce_field( 'dfence_settings' );
				echo '<input type="hidden" name="action" value="dfence_settings">';
				echo '<input type="hidden" name="sp_section" value="profiles">';
				echo '<input type="hidden" name="sp_profile_action" value="delete">';
				echo '<input type="hidden" name="sp_profile_index" value="' . esc_attr( (string) $index ) . '">';
				echo '<button class="button" type="submit">' . esc_html__( 'Delete', 'dfence' ) . '</button>';
				echo '</form></td></tr>';
			}
			echo '</tbody></table>';
		}

		$editingProfile = null;
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( isset( $_GET['sp_edit_profile'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- prefill lookup only.
			$want = sanitize_text_field( wp_unslash( $_GET['sp_edit_profile'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- matched against stored names below.
			foreach ( $profiles as $candidate ) {
				if ( is_array( $candidate ) && ( $candidate['name'] ?? '' ) === $want ) {
					$editingProfile = $candidate;
					break;
				}
			}
		}
		$profileTitle = null !== $editingProfile ? __( 'Edit custom profile', 'dfence' ) : __( 'Add custom profile', 'dfence' );
		echo '<h3>' . esc_html( $profileTitle ) . '</h3>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<input type="hidden" name="sp_section" value="profiles">';
		echo '<input type="hidden" name="sp_profile_action" value="' . ( null !== $editingProfile ? 'update' : 'add' ) . '">';
		if ( null !== $editingProfile ) {
			echo '<input type="hidden" name="sp_profile_original" value="' . esc_attr( (string) ( $editingProfile['name'] ?? '' ) ) . '">';
		}
		$ep = is_array( $editingProfile ) ? $editingProfile : [];
		echo '<div class="sp-toolbar">';
		echo '<div class="sp-field"><label for="sp-prof-name">' . esc_html__( 'Name', 'dfence' ) . '</label>';
		echo '<input id="sp-prof-name" name="sp_profile_name" type="text" required maxlength="32" value="' . esc_attr( (string) ( $ep['name'] ?? '' ) ) . '" placeholder="shop-search"></div>';
		echo '<div class="sp-field"><label for="sp-prof-path">' . esc_html__( 'Path', 'dfence' ) . '</label>';
		echo '<input id="sp-prof-path" name="sp_profile_path" type="text" required maxlength="200" value="' . esc_attr( (string) ( $ep['path'] ?? '' ) ) . '" placeholder="/shop/search"></div>';
		echo '<div class="sp-field"><label for="sp-prof-match">' . esc_html__( 'Match', 'dfence' ) . '</label>';
		echo '<select id="sp-prof-match" name="sp_profile_match">';
		foreach ( [ 'prefix' => __( 'Prefix', 'dfence' ), 'contains' => __( 'Contains', 'dfence' ), 'exact' => __( 'Exact', 'dfence' ) ] as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '"' . selected( (string) ( $ep['match'] ?? 'prefix' ), $value, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select></div>';
		echo '<div class="sp-field"><label for="sp-prof-cap">' . esc_html__( 'Capacity (requests)', 'dfence' ) . '</label>';
		echo '<input id="sp-prof-cap" name="sp_profile_capacity" type="number" min="1" max="10000" value="' . esc_attr( (string) ( $ep['capacity'] ?? 60 ) ) . '"></div>';
		echo '<div class="sp-field"><label for="sp-prof-refill">' . esc_html__( 'Refill (tokens/second)', 'dfence' ) . '</label>';
		echo '<input id="sp-prof-refill" name="sp_profile_refill" type="number" min="0.01" max="1000" step="0.01" value="' . esc_attr( (string) ( $ep['refill_per_second'] ?? 1 ) ) . '"></div>';
		echo '<div class="sp-field"><label for="sp-prof-ttl">' . esc_html__( 'TTL (seconds)', 'dfence' ) . '</label>';
		echo '<input id="sp-prof-ttl" name="sp_profile_ttl" type="number" min="60" max="86400" value="' . esc_attr( (string) ( $ep['ttl_seconds'] ?? 300 ) ) . '"></div>';
		echo '</div>';
		echo '<label class="sp-check"><input type="checkbox" name="sp_profile_fail_open" value="1"' . checked( ! isset( $ep['fail_open'] ) || ! empty( $ep['fail_open'] ), true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Fail open on storage errors (recommended)', 'dfence' ) . '</span></span></label>';
		submit_button( null !== $editingProfile ? __( 'Save profile', 'dfence' ) : __( 'Add profile', 'dfence' ) );
		echo '</form>';
		$this->cardClose();

		if ( $this->bootstrap->entitlements()->can( 'analytics.scheduled_reports' ) || $this->bootstrap->entitlements()->can( 'analytics.alerts' ) ) {
			$this->cardOpen( __( 'Reports & alerts', 'dfence' ), __( 'Email summaries and instant attack alerts.', 'dfence' ), 'sp-col-6' );
			echo '<h3 style="margin-top:0">' . esc_html__( 'Daily report', 'dfence' ) . '</h3>';
			echo '<p>' . esc_html__( 'Off by default: no email is sent until enabled here. Once on, an email summary of the previous UTC day is sent daily. Leave the recipient blank to mail the site admin address.', 'dfence' ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			wp_nonce_field( 'dfence_settings' );
			echo '<input type="hidden" name="action" value="dfence_settings">';
			echo '<input type="hidden" name="sp_section" value="report">';
			$reportOptIn = ! empty( $settings['report_opt_in'] );
			echo '<label class="sp-check"><input type="checkbox" name="sp_report_opt_in" value="1"' . checked( $reportOptIn, true, false ) . '> '
				. '<span class="sp-check-text"><span>' . esc_html__( 'Send me the daily email report', 'dfence' ) . '</span></span></label>';
			echo '<div class="sp-field"><label for="sp-report-recipient">' . esc_html__( 'Report recipient', 'dfence' ) . '</label>';
			$reportRecipient = (string) ( $settings['report_recipient'] ?? 'admin' );
			echo '<input id="sp-report-recipient" name="sp_report_recipient" type="email" value="' . esc_attr( 'admin' === $reportRecipient ? '' : $reportRecipient ) . '" placeholder="' . esc_attr__( 'site admin (default)', 'dfence' ) . '"></div>';
			echo '<p><button class="button" type="submit">' . esc_html__( 'Save report recipient', 'dfence' ) . '</button></p>';
			echo '</form>';

			$this->renderAlerts( $settings );
			$this->cardClose();
		}

		if ( $this->bootstrap->entitlements()->can( 'geo.countries' ) ) {
			$this->cardOpen( __( 'Country blocking', 'dfence' ), __( 'Visitor countries resolve locally from the bundled offline database.', 'dfence' ), 'sp-col-6' );
			$this->renderGeo( $settings );
			$this->cardClose();
		}

		$securityDesc = $this->bootstrap->entitlements()->can( 'hardening.module' )
			? __( 'Two-factor login, hardening and file integrity.', 'dfence' )
			: __( 'Two-factor login.', 'dfence' );
		$this->cardOpen( __( 'Security', 'dfence' ), $securityDesc, 'sp-col-12' );
		$this->renderTwoFactorPolicy( $settings );
		$this->renderHardening( $settings );
		$this->renderIntegrity( $settings );
		$this->cardClose();

		$this->cardOpen( __( 'Diagnostics', 'dfence' ), __( 'Runtime state for support and troubleshooting.', 'dfence' ), 'sp-col-12' );
		echo '<dl class="sp-diag-grid">';
		foreach ( $diag as $label => $value ) {
			echo '<div class="sp-diag-item"><dt>' . esc_html( $label ) . '</dt><dd>' . esc_html( $value ) . '</dd></div>';
		}
		echo '</dl>';
		$this->cardClose();

		echo '</div>'; // .sp-grid
		echo '</main></div></div>';
	}

	public function handlePost(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}
		check_admin_referer( 'dfence_settings' );

		$section  = isset( $_POST['sp_section'] ) ? sanitize_key( wp_unslash( $_POST['sp_section'] ) ) : 'retention'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
		// Writes always start from raw blog settings (M12): starting
		// from the network-resolved view would leak locked values.
		$settings = $this->bootstrap->blogSettings();

		if ( 'profiles' === $section ) {
			$profiles = isset( $settings['rate_profiles'] ) && is_array( $settings['rate_profiles'] ) ? array_values( $settings['rate_profiles'] ) : [];
			$cap      = Limits::ceiling( $this->bootstrap->entitlements()->limit( 'ratelimit.profiles_max' ) );
			$action   = isset( $_POST['sp_profile_action'] ) ? sanitize_key( wp_unslash( $_POST['sp_profile_action'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitize_key + allowlisted branch.

			if ( 'update' === $action ) {
				$original = isset( $_POST['sp_profile_original'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_profile_original'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- matched against stored names.
				$rawInput = [
					'name'              => isset( $_POST['sp_profile_name'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_profile_name'] ) ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- normalized by validator.
					'path'              => isset( $_POST['sp_profile_path'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_profile_path'] ) ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated below.
					'match'             => isset( $_POST['sp_profile_match'] ) ? sanitize_key( wp_unslash( $_POST['sp_profile_match'] ) ) : 'prefix', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted in validator.
					'capacity'          => isset( $_POST['sp_profile_capacity'] ) ? (int) wp_unslash( $_POST['sp_profile_capacity'] ) : 60, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + validated.
					'refill_per_second' => isset( $_POST['sp_profile_refill'] ) ? (float) wp_unslash( $_POST['sp_profile_refill'] ) : 1.0, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + validated.
					'ttl_seconds'       => isset( $_POST['sp_profile_ttl'] ) ? (int) wp_unslash( $_POST['sp_profile_ttl'] ) : 300, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
					'fail_open'         => isset( $_POST['sp_profile_fail_open'] ),
				];
				$updated = ProfileValidator::updateExisting( $rawInput, $profiles, $original );
				if ( ! $updated['ok'] ) {
					wp_safe_redirect(
						wp_nonce_url(
							add_query_arg(
								[
									'sp_error'          => 'invalid_profile',
									'sp_profile_errors' => rawurlencode( (string) json_encode( $updated['errors'] ) ),
								],
								admin_url( 'admin.php?page=dfence-settings' )
							),
							'dfence_view'
						)
					);
					exit;
				}
				$settings['rate_profiles'] = $updated['profiles'];
				$this->save( $settings, 'profile_updated' );
			}

			if ( 'delete' === $action ) {
				$index = isset( $_POST['sp_profile_index'] ) ? (int) wp_unslash( $_POST['sp_profile_index'] ) : -1; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int, bounds checked.
				if ( isset( $profiles[ $index ] ) ) {
					array_splice( $profiles, $index, 1 );
				}
				$settings['rate_profiles'] = array_values( $profiles );
				$this->save( $settings, 'profile_deleted' );
			}

			$result = ProfileValidator::normalize(
				[
					'name'              => isset( $_POST['sp_profile_name'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_profile_name'] ) ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- normalized by ProfileValidator.
					'path'              => isset( $_POST['sp_profile_path'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_profile_path'] ) ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated below.
					'match'             => isset( $_POST['sp_profile_match'] ) ? sanitize_key( wp_unslash( $_POST['sp_profile_match'] ) ) : 'prefix', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted in validator.
					'capacity'          => isset( $_POST['sp_profile_capacity'] ) ? (int) wp_unslash( $_POST['sp_profile_capacity'] ) : 60, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
					'refill_per_second' => isset( $_POST['sp_profile_refill'] ) ? (float) wp_unslash( $_POST['sp_profile_refill'] ) : 1.0, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
					'ttl_seconds'       => isset( $_POST['sp_profile_ttl'] ) ? (int) wp_unslash( $_POST['sp_profile_ttl'] ) : 300, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
					'fail_open'         => isset( $_POST['sp_profile_fail_open'] ),
				],
				$profiles,
				$cap
			);
			if ( ! $result['ok'] || null === $result['profile'] ) {
				wp_safe_redirect(
					wp_nonce_url(
						add_query_arg(
							[
								'sp_error'           => 'invalid_profile',
								'sp_profile_errors'  => rawurlencode( (string) json_encode( $result['errors'] ) ),
							],
							admin_url( 'admin.php?page=dfence-settings' )
						),
						'dfence_view'
					)
				);
				exit;
			}
			$profiles[]                = $result['profile'];
			$settings['rate_profiles'] = array_values( $profiles );
			$this->save( $settings, 'profile_added' );
		}

		if ( 'report' === $section ) {
			$recipient = isset( $_POST['sp_report_recipient'] ) ? sanitize_email( wp_unslash( $_POST['sp_report_recipient'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitize_email + validated below.
			$settings['report_recipient'] = ( '' === $recipient || false !== filter_var( $recipient, FILTER_VALIDATE_EMAIL ) ) ? ( '' === $recipient ? 'admin' : $recipient ) : 'admin';
			$settings['report_opt_in']    = isset( $_POST['sp_report_opt_in'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce checked above.
			if ( $settings['report_opt_in'] ) {
				if ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_event' ) && ! wp_next_scheduled( 'dfence_daily_report' ) ) {
					$tomorrow = strtotime( 'tomorrow 08:00 UTC' );
					wp_schedule_event( false !== $tomorrow ? $tomorrow : time() + 3600, 'daily', 'dfence_daily_report' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
				}
			} elseif ( function_exists( 'wp_clear_scheduled_hook' ) ) {
				wp_clear_scheduled_hook( 'dfence_daily_report' );
			}
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'privacy' === $section ) {
			$wanted = isset( $_POST['sp_store_raw_ip'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce checked above.
			$settings['store_raw_ip'] = $wanted;
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'captcha' === $section ) {
			$provider = isset( $_POST['sp_captcha_provider'] ) ? sanitize_key( wp_unslash( $_POST['sp_captcha_provider'] ) ) : 'turnstile'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- normalized below.
			$settings['captcha_provider'] = \Dfence\Challenge\CaptchaProvider::normalize( $provider );
			$settings['captcha_site_key'] = isset( $_POST['sp_captcha_site_key'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_captcha_site_key'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- public key, sanitized.
			$secret = isset( $_POST['sp_captcha_secret'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_captcha_secret'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- secret, never rendered.
			if ( '' !== $secret ) {
				$settings['captcha_secret'] = $secret;
			}
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'two_factor' === $section ) {
			$settings[ \Dfence\Auth\TwoFactor::POLICY_KEY ] = ! empty( $_POST['sp_require_2fa'] );
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'hardening' === $section ) {
			$posted = isset( $_POST['sp_hardening'] ) && is_array( $_POST['sp_hardening'] ) ? (array) wp_unslash( $_POST['sp_hardening'] ) : []; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted keys, booleans below.
			$state  = [];
			foreach ( \Dfence\Hardening\Hardening::TOGGLES as $toggleKey ) {
				$state[ $toggleKey ] = ! empty( $posted[ $toggleKey ] );
			}
			$settings[ \Dfence\Hardening\Hardening::KEY ] = $state;
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'alerts' === $section ) {
			$window = isset( $_POST['sp_alerts_window'] ) ? (int) wp_unslash( $_POST['sp_alerts_window'] ) : 5; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
			$blocks = isset( $_POST['sp_alerts_blocks'] ) ? (int) wp_unslash( $_POST['sp_alerts_blocks'] ) : 25; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
			$challs = isset( $_POST['sp_alerts_challenges'] ) ? (int) wp_unslash( $_POST['sp_alerts_challenges'] ) : 50; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
			$settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_ENABLED ]    = ! empty( $_POST['sp_alerts_enabled'] );
			$settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_WINDOW ]     = max( 1, min( 60, $window ) );
			$settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_BLOCKS ]     = max( 1, min( 100000, $blocks ) );
			$settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_CHALLENGES ] = max( 1, min( 100000, $challs ) );
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'geo' === $section ) {
			$blockRaw = isset( $_POST['sp_geo_block'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sp_geo_block'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- split + ISO-validated below.
			$chalRaw  = isset( $_POST['sp_geo_challenge'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sp_geo_challenge'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- split + ISO-validated below.
			$settings['geo_block_countries']     = self::parseCountryList( $blockRaw );
			$settings['geo_challenge_countries'] = self::parseCountryList( $chalRaw );
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'file_scan' === $section ) {
			$settings['file_scan_enabled'] = ! empty( $_POST['sp_file_scan_enabled'] );
			$settings[ \Dfence\Integrity\ScanReportMailer::SETTING_ENABLED ] = ! empty( $_POST['sp_file_scan_alerts'] );
			$this->save( $settings, 'settings_saved' );
		}

		if ( 'proxies' === $section ) {
			$raw   = isset( $_POST['sp_trusted_proxies'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sp_trusted_proxies'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- per-entry IP validation below.
			$lines = array_filter( array_map( 'trim', explode( "\n", $raw ) ) );
			$valid    = [];
			$invalid  = 0;
			foreach ( $lines as $line ) {
				if ( self::validProxyEntry( $line ) ) {
					$valid[] = $line;
				} else {
					$invalid++;
				}
			}
			$settings['trusted_proxies'] = array_slice( $valid, 0, 50 );
			$settings['crawler_verification'] = ! empty( $_POST['sp_crawler_verification'] );
			if ( $invalid > 0 ) {
				// Still save the valid subset, but tell the admin what was dropped.
				if ( function_exists( 'update_option' ) ) {
					update_option( 'dfence_settings', $settings, false );
				}
				Bootstrap::bumpPolicyVersion();
				wp_safe_redirect(
					wp_nonce_url(
						add_query_arg(
							[
								'sp_error'          => 'invalid_profile',
								'sp_profile_errors' => rawurlencode( (string) json_encode( [ sprintf( '%d trusted-proxy entr%s ignored (invalid IP/CIDR).', $invalid, 1 === $invalid ? 'y was' : 'ies were' ) ] ) ),
							],
							admin_url( 'admin.php?page=dfence-settings' )
						),
						'dfence_view'
					)
				);
				exit;
			}
		} else {
			$days    = isset( $_POST['sp_retention_days'] ) ? (int) wp_unslash( $_POST['sp_retention_days'] ) : 7; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped to edition ceiling.
			$ceiling = $this->bootstrap->entitlements()->limit( 'retention.events_days_max' );
			$settings['retention_days'] = Limits::isUnlimited( $ceiling ) ? max( 1, $days ) : max( 1, min( (int) $ceiling, $days ) );
		}

		$this->save( $settings, 'settings_saved' );
	}

	/** @param array<string, mixed> $settings */
	private function save( array $settings, string $ok ): void {
		if ( function_exists( 'update_option' ) ) {
			update_option( 'dfence_settings', $settings, false );
		}
		Bootstrap::bumpPolicyVersion();
		wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_ok', $ok, admin_url( 'admin.php?page=dfence-settings' ) ), 'dfence_view' ) );
		exit;
	}

	/** @param array<string, mixed> $settings */
	private function renderTwoFactorPolicy( array $settings ): void {
		$on = ! empty( $settings[ \Dfence\Auth\TwoFactor::POLICY_KEY ] );
		echo '<h3 style="margin-top:0">' . esc_html__( 'Two-factor login', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html__( 'Free and Pro. Each user enrolls from their own profile screen with any authenticator app; recovery codes are single-use. Enrolled users are prompted for a code after their password. This policy asks administrators to enroll — it never locks out an account that has not enrolled yet, and DFENCE_DISABLE_2FA in wp-config is the break-glass escape.', 'dfence' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<input type="hidden" name="sp_section" value="two_factor">';
		echo '<label class="sp-check"><input type="checkbox" name="sp_require_2fa" value="1"' . checked( $on, true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Ask administrators to enroll in two-factor login', 'dfence' ) . '</span></span></label>';
		echo '<p><button class="button" type="submit">' . esc_html__( 'Save two-factor policy', 'dfence' ) . '</button></p>';
		echo '</form>';
	}

	/** @param array<string, mixed> $settings */
	private function renderHardening( array $settings ): void {
		$state   = isset( $settings[ \Dfence\Hardening\Hardening::KEY ] ) && is_array( $settings[ \Dfence\Hardening\Hardening::KEY ] )
			? $settings[ \Dfence\Hardening\Hardening::KEY ]
			: [];

		$rows = [
			'xmlrpc'       => [
				__( 'Disable XML-RPC', 'dfence' ),
				__( 'Blocks XML-RPC entirely, including pingback. Enable only if no app or service needs XML-RPC.', 'dfence' ),
			],
			'user_enum'    => [
				__( 'Block user enumeration', 'dfence' ),
				__( 'Returns 404 for numeric ?author=N scans and 401 for the REST users list to logged-out visitors.', 'dfence' ),
			],
			'file_editor'  => [
				__( 'Disable the plugin/theme file editor', 'dfence' ),
				__( 'Defines DISALLOW_FILE_EDIT so a compromised admin account cannot edit PHP from wp-admin.', 'dfence' ),
			],
			'headers'      => [
				__( 'Send security headers', 'dfence' ),
				__( 'X-Content-Type-Options: nosniff · Referrer-Policy: strict-origin-when-cross-origin · X-Frame-Options: SAMEORIGIN.', 'dfence' ),
			],
			'uploads_php'  => [
				__( 'Block PHP execution in uploads', 'dfence' ),
				__( 'Apache only. The rule is shown for you to add to your server config (uploads/.htaccess); the plugin never writes to the uploads directory. Nginx needs an equivalent location rule.', 'dfence' ),
			],
		];

		echo '<h3>' . esc_html__( 'Hardening', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html__( 'WordPress-level hardening, independent of request inspection. Every toggle is reversible on the next save; none of them run inside a visitor request.', 'dfence' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<input type="hidden" name="sp_section" value="hardening">';
		foreach ( $rows as $key => [ $label, $description ] ) {
			echo '<label class="sp-check"><input type="checkbox" name="sp_hardening[' . esc_attr( $key ) . ']" value="1"'
				. checked( ! empty( $state[ $key ] ), true, false ) . '> '
				. '<span class="sp-check-text"><strong>' . esc_html( $label ) . '</strong>'
				. '<span class="sp-check-hint">' . esc_html( $description ) . '</span></span></label>';
		}
		echo '<p><button class="button" type="submit">' . esc_html__( 'Save hardening', 'dfence' ) . '</button></p>';
		echo '</form>';
	}

	private function renderNotices(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( isset( $_GET['sp_ok'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only notice reflection, allowlisted below.
			$ok       = sanitize_key( wp_unslash( $_GET['sp_ok'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
			$messages = [
				'settings_saved'  => __( 'Settings saved.', 'dfence' ),
				'profile_added'   => __( 'Profile added. It applies to matching requests immediately.', 'dfence' ),
				'profile_updated' => __( 'Profile updated.', 'dfence' ),
				'profile_deleted' => __( 'Profile deleted.', 'dfence' ),
				'file_scan_done'    => __( 'File-integrity scan complete.', 'dfence' ),
				'file_scan_error'   => __( 'The file-integrity scan could not complete. Check the server error log.', 'dfence' ),
			];
			if ( isset( $messages[ $ok ] ) ) {
				echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $messages[ $ok ] ) . '</p></div>';
			}
		}
		if ( isset( $_GET['sp_error'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only reflection, escaped.
			$errorKey = sanitize_key( wp_unslash( $_GET['sp_error'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
			if ( 'requires_pro' === $errorKey ) {
				echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html__( 'That setting is not available in this edition.', 'dfence' ) . '</p></div>';
			}
		}
		if ( isset( $_GET['sp_error'] ) && 'invalid_profile' === sanitize_key( wp_unslash( $_GET['sp_error'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compare only.
			$errors = isset( $_GET['sp_profile_errors'] ) ? json_decode( sanitize_text_field( wp_unslash( $_GET['sp_profile_errors'] ) ), true ) : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- decoded, escaped on output.
			echo '<div class="notice notice-error"><p>';
			echo esc_html( is_array( $errors ) ? implode( ' ', array_map( 'strval', $errors ) ) : __( 'That profile is invalid. Check the values and try again.', 'dfence' ) );
			echo '</p></div>';
		}
	}

	/** @return string[] */
	private static function parseCountryList( string $raw ): array {
		$parts = preg_split( '/[\s,;]+/', $raw ) ?: [];
		$out   = [];
		foreach ( $parts as $part ) {
			$code = strtoupper( trim( $part ) );
			if ( (bool) preg_match( '/^[A-Z]{2}$/', $code ) ) {
				$out[ $code ] = true;
			}
		}
		$codes = array_keys( $out );
		sort( $codes, SORT_STRING );
		return $codes;
	}

	/** @param array<string, mixed> $settings */
	private function renderAlerts( array $settings ): void {
		$on      = ! empty( $settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_ENABLED ] );
		$window  = (int) ( $settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_WINDOW ] ?? 5 );
		$blocks  = (int) ( $settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_BLOCKS ] ?? 25 );
		$challs  = (int) ( $settings[ \Dfence\Logging\AttackAlertEvaluator::SETTING_CHALLENGES ] ?? 50 );

		echo '<h3>' . esc_html__( 'Attack alerts', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html__( 'When blocks or challenges cross the thresholds inside the window, Dfence emails the report recipient (at most once every 15 minutes). Messages contain counts and top paths only — never request values.', 'dfence' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<input type="hidden" name="sp_section" value="alerts">';
		echo '<label class="sp-check"><input type="checkbox" name="sp_alerts_enabled" value="1"' . checked( $on, true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Enable instant attack alerts', 'dfence' ) . '</span></span></label>';
		echo '<div class="sp-toolbar" style="margin-bottom:0">';
		echo '<div class="sp-field"><label for="sp-alerts-window">' . esc_html__( 'Window (minutes)', 'dfence' ) . '</label>';
		echo '<input id="sp-alerts-window" name="sp_alerts_window" type="number" min="1" max="60" value="' . esc_attr( (string) $window ) . '" ' . '></div>';
		echo '<div class="sp-field"><label for="sp-alerts-blocks">' . esc_html__( 'Blocks threshold', 'dfence' ) . '</label>';
		echo '<input id="sp-alerts-blocks" name="sp_alerts_blocks" type="number" min="1" value="' . esc_attr( (string) $blocks ) . '" ' . '></div>';
		echo '<div class="sp-field"><label for="sp-alerts-challs">' . esc_html__( 'Challenges threshold', 'dfence' ) . '</label>';
		echo '<input id="sp-alerts-challs" name="sp_alerts_challenges" type="number" min="1" value="' . esc_attr( (string) $challs ) . '" ' . '></div>';
		echo '</div>';
		echo '<p><button class="button" type="submit"' . '>' . esc_html__( 'Save attack alerts', 'dfence' ) . '</button></p>';
		echo '</form>';
	}

	/** @param array<string, mixed> $settings */
	private function renderGeo( array $settings ): void {
		$block   = self::countryText( $settings['geo_block_countries'] ?? [] );
		$challs  = self::countryText( $settings['geo_challenge_countries'] ?? [] );

		echo '<p style="margin-top:0">' . esc_html__( 'Countries are resolved locally from a bundled offline database (DB-IP Lite, CC BY 4.0) — no lookups leave the server. Unknown, private and IPv6 addresses are never gated. Lists rank with explicit restrictions, above rate limiting and rules; verified browsers skip the challenge list but never the block list.', 'dfence' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<input type="hidden" name="sp_section" value="geo">';
		echo '<div class="sp-field"><label for="sp-geo-block">' . esc_html__( 'Block these countries (ISO codes, comma separated)', 'dfence' ) . '</label>';
		echo '<textarea id="sp-geo-block" name="sp_geo_block" rows="2" cols="60" class="large-text code" ' . '>' . esc_textarea( $block ) . '</textarea></div>';
		echo '<div class="sp-field"><label for="sp-geo-challenge">' . esc_html__( 'Challenge these countries', 'dfence' ) . '</label>';
		echo '<textarea id="sp-geo-challenge" name="sp_geo_challenge" rows="2" cols="60" class="large-text code" ' . '>' . esc_textarea( $challs ) . '</textarea></div>';
		echo '<p><button class="button" type="submit"' . '>' . esc_html__( 'Save country lists', 'dfence' ) . '</button></p>';
		echo '</form>';
	}

	/** @param array<string, mixed> $settings */
	private function renderIntegrity( array $settings ): void {
		$scanner = $this->bootstrap->fileIntegrityScanner();
		$on      = ! empty( $settings[ 'file_scan_enabled' ] );

		echo '<h3>' . esc_html__( 'File-integrity scan', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html__( 'Compares WordPress core and installed plugin files against the official wordpress.org checksums. Read-only, scheduled daily, and never in the front-end request path. Only differing or missing files are listed. New findings after a scan can be mailed to the report recipient (throttled to one mail per 15 minutes).', 'dfence' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_settings' );
		echo '<input type="hidden" name="action" value="dfence_settings">';
		echo '<input type="hidden" name="sp_section" value="file_scan">';
		echo '<label class="sp-check"><input type="checkbox" name="sp_file_scan_enabled" value="1"' . checked( $on, true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Run the scan daily', 'dfence' ) . '</span></span></label>';
		echo '<label class="sp-check"><input type="checkbox" name="sp_file_scan_alerts" value="1"' . checked( ! empty( $settings[ \Dfence\Integrity\ScanReportMailer::SETTING_ENABLED ] ), true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Email me when a scan finds something new', 'dfence' ) . '</span></span></label>';
		echo '<p><button class="button" type="submit"' . '>' . esc_html__( 'Save scan schedule', 'dfence' ) . '</button></p>';
		echo '</form>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_file_scan' );
		echo '<input type="hidden" name="action" value="dfence_file_scan">';
		echo '<p><button class="button" type="submit"' . '>' . esc_html__( 'Run a scan now', 'dfence' ) . '</button></p>';
		echo '</form>';

		$findings = $scanner->latestFindings( 50 );
		if ( [] === $findings ) {
			echo '<p>' . esc_html__( 'No findings yet. Run a scan to populate this list.', 'dfence' ) . '</p>';
			return;
		}
		echo '<p>' . esc_html( sprintf(
			/* translators: 1: finding count, 2: last scan time. */
			__( '%1$d finding(s) from the last scan (%2$s UTC).', 'dfence' ),
			count( $findings ),
			$scanner->lastScanAt()
		) ) . '</p>';
		echo '<table class="widefat striped"><thead><tr>';
		foreach ( [ __( 'Path', 'dfence' ), __( 'Status', 'dfence' ), __( 'Source', 'dfence' ), __( 'Scanned', 'dfence' ) ] as $heading ) {
			echo '<th scope="col">' . esc_html( $heading ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $findings as $f ) {
			echo '<tr><td><code>' . esc_html( $f['path'] ) . '</code></td><td>' . esc_html( $f['status'] ) . '</td><td>' . esc_html( $f['detail'] ) . '</td><td>' . esc_html( $f['scanned_at'] ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/** @param mixed $value */
	private static function countryText( $value ): string {
		$parts = is_array( $value ) ? $value : ( is_string( $value ) ? ( preg_split( '/[\s,;]+/', $value ) ?: [] ) : [] );
		$out   = [];
		foreach ( $parts as $part ) {
			$code = strtoupper( trim( (string) $part ) );
			if ( (bool) preg_match( '/^[A-Z]{2}$/', $code ) ) {
				$out[] = $code;
			}
		}
		sort( $out, SORT_STRING );
		return implode( ', ', $out );
	}

	public static function validProxyEntry( string $entry ): bool {
		$entry = trim( $entry );
		if ( str_contains( $entry, '/' ) ) {
			[ $ip, $bits ] = explode( '/', $entry, 2 );
			return false !== filter_var( $ip, FILTER_VALIDATE_IP ) && ctype_digit( $bits ) && (int) $bits <= 128;
		}
		return false !== filter_var( $entry, FILTER_VALIDATE_IP );
	}

	/** @return array<string, string> */
	private function diagnostics(): array {
		$settings = $this->bootstrap->settings();
		$storage  = $this->bootstrap->rateLimiter()->storage();
		$guarantees = $storage->guarantees();
		return [
			__( 'Edition', 'dfence' )          => $this->bootstrap->entitlements()->edition(),
			__( 'Rate-limit storage', 'dfence' ) => $storage->name() . ' (atomic: ' . ( $guarantees['atomic'] ? 'yes' : 'no' ) . ', persistent: ' . ( $guarantees['persistent'] ? 'yes' : 'no' ) . ')',
			__( 'Policy version', 'dfence' )    => 'v' . (int) ( $settings['policy_version'] ?? 1 ),
			__( 'Schema version', 'dfence' )   => 'v' . \Dfence\Core\Lifecycle::SCHEMA_VERSION,
			__( 'Trusted proxies', 'dfence' )   => (string) count( (array) ( $settings['trusted_proxies'] ?? [] ) ),
			__( 'Adaptive thresholds', 'dfence' ) => $this->bootstrap->entitlements()->can( 'ratelimit.adaptive' )
				? sprintf( 'enabled (%s store)', $this->bootstrap->adaptiveThresholds()->storeName() )
				: __( 'not available', 'dfence' ),
			__( 'Escalation ladder', 'dfence' ) => $this->bootstrap->escalationLadder()->enabled()
				? __( 'enabled (429 → challenge → restrict)', 'dfence' )
				: __( 'not available', 'dfence' ),
			__( 'Adaptive challenge difficulty', 'dfence' ) => $this->bootstrap->adaptiveDifficulty()->enabled()
				? sprintf( 'enabled (+4 bits under pressure, rich-%d ceiling)', \Dfence\Challenge\AdaptiveDifficulty::HARD_CEILING )
				: __( 'not available', 'dfence' ),
			__( 'Event write failures', 'dfence' ) => (string) (int) get_option( 'dfence_event_write_errors', 0 ),
		];
	}
}
