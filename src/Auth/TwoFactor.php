<?php
/**
 * Two-factor login (TOTP) — Free edition, market parity.
 *
 * Flow:
 *  1. wp-login.php password POST → `authenticate` filter (priority 40).
 *     If the user must use a second factor, a short-lived pending token
 *     is created and the browser is redirected to the code step. No
 *     auth cookie is issued before the code is verified.
 *  2. GET wp-login.php?sp_totp=1 with the pending cookie renders a
 *     minimal code form (no theme, no JS dependency).
 *  3. POST with the token + code verifies TOTP (or a single-use recovery
 *     code), sets the auth cookie and redirects. Attempts are throttled
 *     per token (5), and TOTP steps are consumed to prevent replay.
 *
 * Non-form authentication (XML-RPC, REST, WP-CLI, application
 * passwords) is never intercepted: those clients authenticate with
 * per-application credentials and cannot answer a TOTP prompt.
 *
 * Enrollment lives on the user profile screen. The secret is encrypted
 * at rest with a key derived from the site's auth salt; recovery codes
 * are stored only as keyed hashes. `DFENCE_DISABLE_2FA` in
 * wp-config is the break-glass escape (documented, test-only).
 *
 * @package Dfence\Auth
 */

declare(strict_types=1);

namespace Dfence\Auth;

use Dfence\Core\Bootstrap;

final class TwoFactor {

	public const META_SECRET    = 'dfence_2fa_secret';
	public const META_ENABLED   = 'dfence_2fa_enabled';
	public const META_LAST_STEP = 'dfence_2fa_last_step';
	public const META_RECOVERY  = 'dfence_2fa_recovery';
	public const META_PENDING   = 'dfence_2fa_pending';
	/** Enrollment-notice snooze (unix ts); guidelines §11 dismissibility. */
	public const META_NOTICE_SNOOZE = 'dfence_2fa_notice_snooze';
	public const COOKIE          = 'dfence_2fa';
	public const POLICY_KEY      = 'require_2fa_admins';

	private const PENDING_TTL   = 600;
	private const MAX_ATTEMPTS  = 5;
	private const RECOVERY_TTL  = 600;
	/** Notice re-appears after this many seconds (30 days). */
	private const NOTICE_SNOOZE_SECONDS = 2592000;

	public function __construct(
		private readonly Bootstrap $bootstrap,
	) {}

	public function register(): void {
		add_action( 'show_user_profile', [ $this, 'renderProfileSection' ] );
		add_action( 'edit_user_profile', [ $this, 'renderProfileSection' ] );
		// Enrollment actions run through admin-post (the profile page's
		// own form cannot host nested forms).
		add_action( 'admin_post_dfence_2fa', [ $this, 'handleAdminPost' ] );

		add_filter( 'authenticate', [ $this, 'gatePasswordLogin' ], 40, 3 );
		add_action( 'login_init', [ $this, 'handleLoginRequest' ], 1 );
		add_action( 'admin_notices', [ $this, 'enrollmentNotice' ] );
	}

	/* ---------------------------------------------------------------
	 * State helpers
	 * ------------------------------------------------------------- */

	public static function globallyDisabled(): bool {
		return defined( 'DFENCE_DISABLE_2FA' ) && (bool) constant( 'DFENCE_DISABLE_2FA' );
	}

	public function isEnrolled( int $userId ): bool {
		if ( self::globallyDisabled() || $userId < 1 ) {
			return false;
		}
		if ( '1' !== (string) get_user_meta( $userId, self::META_ENABLED, true ) ) {
			return false;
		}
		return null !== $this->secretFor( $userId );
	}

	/** Enrolled, or the site policy requires administrators to enroll. */
	public function isRequired( int $userId ): bool {
		if ( $this->isEnrolled( $userId ) ) {
			return true;
		}
		$settings = $this->bootstrap->settings();
		return ! empty( $settings[ self::POLICY_KEY ] ) && user_can( $userId, 'manage_options' );
	}

	public function policyEnabled(): bool {
		$settings = $this->bootstrap->settings();
		return ! empty( $settings[ self::POLICY_KEY ] );
	}

	private function keyMaterial(): string {
		$salt = defined( 'AUTH_KEY' ) && '' !== (string) AUTH_KEY
			? (string) AUTH_KEY
			: ( function_exists( 'wp_salt' ) ? (string) wp_salt( 'auth' ) : 'dfence-no-salt' );
		return 'dfence-2fa|' . $salt;
	}

	private function secretFor( int $userId ): ?string {
		$stored = get_user_meta( $userId, self::META_SECRET, true );
		if ( ! is_string( $stored ) || '' === $stored ) {
			return null;
		}
		return SecretBox::decrypt( $stored, $this->keyMaterial() );
	}

	private function pendingSecretFor( int $userId ): ?string {
		$stored = get_user_meta( $userId, self::META_PENDING, true );
		if ( ! is_string( $stored ) || '' === $stored ) {
			return null;
		}
		return SecretBox::decrypt( $stored, $this->keyMaterial() );
	}

	/* ---------------------------------------------------------------
	 * Enrollment (profile screen)
	 *
	 * WordPress fires show_user_profile INSIDE the profile <form>, so
	 * nested forms are invalid HTML and their submit is lost. Every
	 * mutation therefore goes through admin-post links with a nonce.
	 * ------------------------------------------------------------- */

	public function renderProfileSection( $profileUser ): void {
		$userId = is_object( $profileUser ) && isset( $profileUser->ID ) ? (int) $profileUser->ID : 0;
		if ( $userId < 1 || ! current_user_can( 'edit_user', $userId ) ) {
			return;
		}

		echo '<h2 id="dfence-2fa">' . esc_html__( 'Two-factor login', 'dfence' ) . '</h2>';

		if ( ! SecretBox::isAvailable() ) {
			echo '<p>' . esc_html__( 'Two-factor login is unavailable on this server: no encryption extension (sodium or openssl) is loaded, so the secret could not be stored safely.', 'dfence' ) . '</p>';
			return;
		}

		if ( self::globallyDisabled() ) {
			echo '<p>' . esc_html__( 'Two-factor login is disabled site-wide by DFENCE_DISABLE_2FA.', 'dfence' ) . '</p>';
			return;
		}

		$enrolled = $this->isEnrolled( $userId );
		$pending  = $this->pendingSecretFor( $userId );
		$notice   = isset( $_GET['sp_2fa'] ) ? sanitize_key( wp_unslash( $_GET['sp_2fa'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- read-only notice, allowlisted.

		if ( 'enabled' === $notice ) {
			echo '<div class="notice notice-success inline"><p>' . esc_html__( 'Two-factor login is now active for this account.', 'dfence' ) . '</p></div>';
		} elseif ( 'disabled' === $notice ) {
			echo '<div class="notice notice-success inline"><p>' . esc_html__( 'Two-factor login was turned off for this account.', 'dfence' ) . '</p></div>';
		} elseif ( 'bad_code' === $notice ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html__( 'That code was not accepted. Codes change every 30 seconds — try the current one.', 'dfence' ) . '</p></div>';
		}

		echo '<p>' . esc_html__( 'An authenticator app (1Password, Authy, Google Authenticator, Aegis, …) generates a six-digit code every 30 seconds. The secret is stored encrypted; recovery codes are stored only as hashes.', 'dfence' ) . '</p>';

		if ( $enrolled ) {
			echo '<p><strong>' . esc_html__( 'Status: active', 'dfence' ) . '</strong></p>';
			echo '<p><a class="button" href="' . esc_url( $this->adminActionUrl( $userId, 'disable' ) ) . '">' . esc_html__( 'Turn off two-factor login', 'dfence' ) . '</a></p>';
			return;
		}

		if ( null !== $pending ) {
			$this->renderSetup( $userId, $pending );
			return;
		}

		echo '<p><a class="button button-primary" href="' . esc_url( $this->adminActionUrl( $userId, 'enable' ) ) . '">' . esc_html__( 'Set up two-factor login', 'dfence' ) . '</a></p>';
	}

	private function renderSetup( int $userId, string $secret ): void {
		$account = function_exists( 'get_userdata' ) ? (string) ( get_userdata( $userId )->user_login ?? '' ) : (string) $userId;
		$uri     = Totp::provisioningUri( $secret, $account, 'Dfence' );
		$grouped = trim( chunk_split( $secret, 4, ' ' ) );
		$codes   = get_transient( $this->recoveryTransientKey( $userId ) );
		$codes   = is_array( $codes ) ? $codes : [];

		echo '<p>' . esc_html__( 'Step 1 — add this account to your authenticator app. Enter the secret manually (the field accepts the spaces), then confirm with a generated code.', 'dfence' ) . '</p>';
		echo '<p><code style="font-size:15px;letter-spacing:1px">' . esc_html( $grouped ) . '</code></p>';
		echo '<p><label for="sp-2fa-uri">' . esc_html__( 'Or paste this otpauth:// link into your app:', 'dfence' ) . '</label><br>';
		echo '<input id="sp-2fa-uri" type="text" readonly class="large-text code" value="' . esc_attr( $uri ) . '"></p>';

		if ( [] !== $codes ) {
			echo '<p><strong>' . esc_html__( 'Recovery codes — store these somewhere safe now; they are shown only once.', 'dfence' ) . '</strong></p>';
			echo '<pre style="padding:12px;background:#fff;border:1px solid #dcdcde">';
			foreach ( $codes as $code ) {
				echo esc_html( (string) $code ) . "\n";
			}
			echo '</pre>';
		}

		echo '<p>' . esc_html__( 'Step 2 — enter the current six-digit code to activate.', 'dfence' ) . '</p>';
		echo '<p><a class="button button-primary" href="' . esc_url( $this->adminActionUrl( $userId, 'confirm' ) ) . '">' . esc_html__( 'Enter code to activate', 'dfence' ) . '</a></p>';
	}

	private function adminActionUrl( int $userId, string $action ): string {
		$url = add_query_arg(
			[
				'action'        => 'dfence_2fa',
				'sp_2fa_action' => $action,
				'user_id'       => $userId,
			],
			admin_url( 'admin-post.php' )
		);
		return wp_nonce_url( $url, 'dfence_2fa' );
	}

	private function profileUrl( int $userId, string $notice ): string {
		$back = function_exists( 'get_edit_user_link' ) ? (string) get_edit_user_link( $userId ) : '';
		if ( '' === $back ) {
			$back = admin_url( 'profile.php' );
		}
		return add_query_arg( 'sp_2fa', $notice, $back );
	}

	/** admin-post endpoint for enable / disable / confirm. */
	public function handleAdminPost(): void {
		if ( ! is_user_logged_in() ) {
			wp_die( esc_html__( 'You must be signed in to change two-factor settings.', 'dfence' ) );
		}
		$userId = isset( $_REQUEST['user_id'] ) ? (int) wp_unslash( $_REQUEST['user_id'] ) : (int) get_current_user_id(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast to int.
		if ( $userId < 1 || ! current_user_can( 'edit_user', $userId ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to change two-factor settings for this user.', 'dfence' ) );
		}
		check_admin_referer( 'dfence_2fa' );

		$action = isset( $_REQUEST['sp_2fa_action'] ) ? sanitize_key( wp_unslash( $_REQUEST['sp_2fa_action'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.

		if ( 'enable' === $action ) {
			$this->newPendingSecret( $userId, Totp::generateRecoveryCodes() );
			wp_safe_redirect( $this->profileUrl( $userId, 'setup' ) );
			exit;
		}

		if ( 'disable' === $action ) {
			foreach ( [ self::META_SECRET, self::META_ENABLED, self::META_LAST_STEP, self::META_RECOVERY, self::META_PENDING ] as $meta ) {
				delete_user_meta( $userId, $meta );
			}
			delete_transient( $this->recoveryTransientKey( $userId ) );
			wp_safe_redirect( $this->profileUrl( $userId, 'disabled' ) );
			exit;
		}

		if ( 'snooze_notice' === $action ) {
			// Guidelines §11: site-wide notices must be dismissible. The
			// reminder re-appears after 30 days (policy still on).
			update_user_meta( $userId, self::META_NOTICE_SNOOZE, (string) ( $this->now() + self::NOTICE_SNOOZE_SECONDS ) );
			wp_safe_redirect( wp_get_referer() ?: admin_url() );
			exit;
		}

		if ( 'confirm' === $action ) {
			$isPost = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
			if ( ! $isPost ) {
				$this->renderConfirmPage( $userId, '' );
				exit;
			}
			$code    = isset( $_POST['sp_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_2fa_code'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- digits filtered by Totp.
			$pending = $this->pendingSecretFor( $userId );
			if ( null === $pending ) {
				wp_safe_redirect( $this->profileUrl( $userId, 'bad_code' ) );
				exit;
			}
			$result = Totp::verify( $pending, $code, $this->now(), null );
			if ( ! $result['valid'] ) {
				wp_safe_redirect( $this->profileUrl( $userId, 'bad_code' ) );
				exit;
			}
			$codes  = get_transient( $this->recoveryTransientKey( $userId ) );
			$codes  = is_array( $codes ) ? array_map( 'strval', $codes ) : [];
			$hashes = array_map( fn ( string $c ): string => Totp::hashRecovery( $c, $this->keyMaterial() ), $codes );

			update_user_meta( $userId, self::META_SECRET, (string) SecretBox::encrypt( $pending, $this->keyMaterial() ) );
			update_user_meta( $userId, self::META_ENABLED, '1' );
			update_user_meta( $userId, self::META_LAST_STEP, (int) $result['step'] );
			update_user_meta( $userId, self::META_RECOVERY, $hashes );
			delete_user_meta( $userId, self::META_PENDING );
			delete_transient( $this->recoveryTransientKey( $userId ) );
			wp_safe_redirect( $this->profileUrl( $userId, 'enabled' ) );
			exit;
		}

		wp_safe_redirect( $this->profileUrl( $userId, 'setup' ) );
		exit;
	}

	/** Minimal standalone confirmation page (no theme dependency). */
	private function renderConfirmPage( int $userId, string $error ): void {
		$action = wp_nonce_url(
			add_query_arg(
				[
					'action'        => 'dfence_2fa',
					'sp_2fa_action' => 'confirm',
					'user_id'       => $userId,
				],
				admin_url( 'admin-post.php' )
			),
			'dfence_2fa'
		);
		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'X-Frame-Options: DENY' );
		header( 'X-Content-Type-Options: nosniff' );
		?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?php echo esc_html__( 'Activate two-factor login', 'dfence' ); ?></title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;margin:0;padding:8vh 16px;color:#111827}
.sp2fa{max-width:380px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:32px;box-shadow:0 1px 3px rgba(15,23,42,.08)}
h1{font-size:20px;margin:0 0 8px}p{font-size:14px;line-height:1.5}
label{display:block;font-weight:600;margin:20px 0 6px;font-size:13px}
input[type=text]{width:100%;padding:10px;font-size:20px;letter-spacing:4px;text-align:center;border:1px solid #cbd5e1;border-radius:6px;box-sizing:border-box}
input[type=text]:focus{border-color:#059669;box-shadow:0 0 0 3px rgba(5,150,105,.25);outline:none}
button{margin-top:18px;width:100%;padding:10px 16px;background:#059669;color:#fff;border:0;border-radius:6px;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:#047857}
a{display:block;text-align:center;margin-top:14px;font-size:13px}
.sp2fa-error{background:#fef2f2;border-left:4px solid #dc2626;padding:10px 12px;font-size:13px;margin:16px 0}
</style>
</head>
<body>
<main class="sp2fa">
<h1><?php echo esc_html__( 'Activate two-factor login', 'dfence' ); ?></h1>
<p><?php echo esc_html__( 'Enter the current six-digit code from your authenticator app.', 'dfence' ); ?></p>
<?php if ( '' !== $error ) : ?>
<div class="sp2fa-error"><?php echo esc_html( $error ); ?></div>
<?php endif; ?>
<form method="post" action="<?php echo esc_url( $action ); ?>">
<label for="sp_2fa_code"><?php echo esc_html__( 'Authentication code', 'dfence' ); ?></label>
<input id="sp_2fa_code" name="sp_2fa_code" type="text" inputmode="numeric" autocomplete="one-time-code" autofocus required>
<button type="submit"><?php echo esc_html__( 'Activate', 'dfence' ); ?></button>
</form>
<a href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php echo esc_html__( 'Cancel', 'dfence' ); ?></a>
</main>
</body>
</html>
		<?php
	}

	/** Create a pending secret + one-time display of recovery codes. */
	private function newPendingSecret( int $userId, array $codes ): string {
		$secret = Totp::generateSecret();
		update_user_meta( $userId, self::META_PENDING, (string) SecretBox::encrypt( $secret, $this->keyMaterial() ) );
		set_transient( $this->recoveryTransientKey( $userId ), array_values( $codes ), self::RECOVERY_TTL );
		return $secret;
	}

	private function recoveryTransientKey( int $userId ): string {
		return 'dfence_2fa_recovery_' . $userId;
	}

	/* ---------------------------------------------------------------
	 * Login flow
	 * ------------------------------------------------------------- */

	/**
	 * Password authentication completed: stop here if a second factor is
	 * required. Redirecting is safe — wp-login has not produced output
	 * yet (this runs inside wp_signon before login_header()).
	 *
	 * @param mixed $user
	 * @param mixed $username
	 * @param mixed $password
	 * @return mixed
	 */
	public function gatePasswordLogin( $user, $username, $password ) {
		if ( ! $user instanceof \WP_User || self::globallyDisabled() ) {
			return $user;
		}
		if ( '' === (string) $username || '' === (string) $password ) {
			return $user;
		}
		// Non-form clients cannot answer a TOTP prompt. Application
		// passwords are the sanctioned per-integration bypass (core
		// marks them in a global); any other programmatic password
		// login fails closed rather than skipping the second factor.
		// Only ENROLLED users are gated: the admin policy asks
		// unenrolled admins to enroll (notice) but must never lock
		// them out — there is no secret to verify against yet.
		if ( self::isProgrammaticRequest() ) {
			$appPassword = isset( $GLOBALS['wp_rest_application_password_status'] )
				&& 'authenticated' === $GLOBALS['wp_rest_application_password_status'];
			if ( $appPassword || ! $this->isEnrolled( (int) $user->ID ) ) {
				return $user;
			}
			return new \WP_Error( 'sp_totp_required', __( 'This account requires two-factor login. Use an application password for programmatic access.', 'dfence' ) );
		}
		if ( ! $this->isEnrolled( (int) $user->ID ) ) {
			return $user;
		}

		// Only intercept the standard login form; other front-end forms
		// (membership plugins) fail closed with a clear message.
		$isLoginPost = isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow']
			&& isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD']
			&& isset( $_POST['log'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WordPress core login form, verified by core.
		if ( ! $isLoginPost || isset( $_REQUEST['interim-login'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- core login context detection.
			return new \WP_Error( 'sp_totp_required', __( 'This account requires two-factor login. Sign in at wp-login.php to enter your code.', 'dfence' ) );
		}

		$redirect = isset( $_POST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- core login form.
		$remember = isset( $_POST['rememberme'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- core wp-login form (no nonce field exists there); password already verified by core.
		$token    = $this->createPending( (int) $user->ID, $remember, $redirect );
		if ( null === $token ) {
			return new \WP_Error( 'sp_totp_unavailable', __( 'Two-factor login is temporarily unavailable. Try again in a minute.', 'dfence' ) );
		}

		wp_safe_redirect( add_query_arg( [ 'sp_totp' => '1' ], wp_login_url() ) );
		exit;
	}

	/** GET renders the form; POST verifies it. */
	public function handleLoginRequest(): void {
		if ( self::globallyDisabled() ) {
			return;
		}

		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized above.

		if ( 'POST' === $method && isset( $_POST['sp_totp_token'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- CSRF protected by the single-use pending token.
			$this->completeLogin();
			return;
		}

		$isCodeStep = isset( $_GET['sp_totp'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['sp_totp'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing flag only.
		if ( 'GET' === $method && $isCodeStep ) {
			$pending = $this->readPending();
			if ( null === $pending ) {
				$this->redirectToLogin( 'expired' );
			}
			$this->renderCodePage( $pending, '' );
			exit;
		}
	}

	private function completeLogin(): void {
		check_admin_referer( 'dfence_totp' );
		$token   = isset( $_POST['sp_totp_token'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_totp_token'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- hex token compared below.
		$pending = $this->readPending( $token );
		if ( null === $pending ) {
			$this->redirectToLogin( 'expired' );
		}

		$code    = isset( $_POST['sp_totp_code'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_totp_code'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated by Totp.
		$userId  = (int) $pending['user'];
		$attempt = (int) $pending['attempts'] + 1;

		if ( ! $this->verifySecondFactor( $userId, $code ) ) {
			if ( ! $this->registerFailedAttempt( $token ) ) {
				$this->redirectToLogin( 'locked' );
			}
			$pending['attempts'] = $attempt;
			$this->renderCodePage( $pending, __( 'That code was not accepted. Check your app and try again.', 'dfence' ) );
			exit;
		}

		$this->destroyPending( $token );
		$user = get_user_by( 'id', $userId );
		if ( ! $user instanceof \WP_User ) {
			$this->redirectToLogin( 'expired' );
		}

		wp_set_auth_cookie( $userId, (bool) $pending['remember'], is_ssl() );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook; firing it is required for parity with core login.
		$target = (string) $pending['redirect'];
		wp_safe_redirect( '' !== $target ? $target : admin_url() );
		exit;
	}

	/** TOTP code or single-use recovery code. */
	public function verifySecondFactor( int $userId, string $code ): bool {
		$secret = $this->secretFor( $userId );
		if ( null === $secret ) {
			return false;
		}

		$last  = (int) get_user_meta( $userId, self::META_LAST_STEP, true );
		$check = Totp::verify( $secret, $code, $this->now(), $last > 0 ? $last : null );
		if ( $check['valid'] ) {
			update_user_meta( $userId, self::META_LAST_STEP, (int) $check['step'] );
			return true;
		}

		// Recovery code fallback (contains letters, so never a TOTP).
		$hashes = get_user_meta( $userId, self::META_RECOVERY, true );
		$hashes = is_array( $hashes ) ? array_values( array_filter( $hashes, 'is_string' ) ) : [];
		if ( [] === $hashes ) {
			return false;
		}
		$matched = Totp::verifyRecovery( $code, $hashes, $this->keyMaterial() );
		if ( null === $matched ) {
			return false;
		}
		$remaining = array_values( array_filter( $hashes, static fn ( string $h ): bool => $h !== $matched ) );
		update_user_meta( $userId, self::META_RECOVERY, $remaining );
		return true;
	}

	private function createPending( int $userId, bool $remember, string $redirect ): ?string {
		$token = bin2hex( random_bytes( 32 ) );
		$data  = [
			'user'     => $userId,
			'attempts' => 0,
			'remember' => $remember,
			'redirect' => $redirect,
			'expires'  => $this->now() + self::PENDING_TTL,
		];
		if ( ! $this->storePending( $token, $data ) ) {
			return null;
		}
		if ( headers_sent() ) {
			return null;
		}
		setcookie(
			self::COOKIE,
			$token,
			[
				'expires'  => $this->now() + self::PENDING_TTL,
				'path'     => defined( 'COOKIEPATH' ) && '' !== COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => defined( 'COOKIE_DOMAIN' ) && '' !== COOKIE_DOMAIN ? (string) COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			]
		);
		return $token;
	}

	/** @return array{user:int, attempts:int, remember:bool, redirect:string, expires:int}|null */
	private function readPending( string $token = '' ): ?array {
		if ( '' === $token ) {
			$token = isset( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- hex compared below.
		}
		$token = preg_replace( '/[^a-f0-9]/', '', $token ) ?? '';
		if ( 64 !== strlen( $token ) ) {
			return null;
		}
		$data = get_transient( $this->pendingKey( $token ) );
		if ( ! is_array( $data ) || ! isset( $data['user'], $data['attempts'], $data['expires'] ) ) {
			return null;
		}
		if ( (int) $data['expires'] < $this->now() ) {
			return null;
		}
		return [
			'user'     => (int) $data['user'],
			'attempts' => (int) $data['attempts'],
			'remember' => ! empty( $data['remember'] ),
			'redirect' => (string) ( $data['redirect'] ?? '' ),
			'expires'  => (int) $data['expires'],
		];
	}

	private function storePending( string $token, array $data ): bool {
		return (bool) set_transient( $this->pendingKey( $token ), $data, self::PENDING_TTL );
	}

	/**
	 * Count a failed code atomically. The attempt counter lives in its own
	 * transient key and is incremented with a single atomic `add`/`incr`
	 * operation (wp_cache_incr, else SQL `ON DUPLICATE KEY UPDATE`), so
	 * concurrent guesses cannot read the same value and each overwrite it:
	 * every guess is counted exactly once. Returns false when the limit is
	 * reached (the pending login is destroyed).
	 */
	private function registerFailedAttempt( string $token ): bool {
		$key   = $this->attemptsKey( $token );
		$count = $this->incrementCounter( $key );
		if ( $count >= self::MAX_ATTEMPTS ) {
			$this->destroyPending( $token );
			delete_transient( $key );
			return false;
		}
		return true;
	}

	/**
	 * Atomic counter increment. A single MySQL upsert both creates the row
	 * and increments it, so two concurrent guesses can never read the same
	 * value and each overwrite it. The new value is read back afterwards;
	 * only this login's key can change between the two statements.
	 *
	 * Not using LAST_INSERT_ID(expr): on the INSERT branch it is overwritten
	 * by the table's own auto-increment id, which would lock the user out on
	 * the first wrong code (found by a runtime test).
	 */
	private function incrementCounter( string $key ): int {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || ! isset( $wpdb->options ) ) {
			return self::MAX_ATTEMPTS; // fail closed: no counter, no more guesses
		}
		$name    = '_transient_' . $key;
		$timeout = '_transient_timeout_' . $key;
		$expires = $this->now() + self::PENDING_TTL;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- atomic counter, deliberately uncached.
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, '1', 'no')
				ON DUPLICATE KEY UPDATE option_value = CAST(option_value AS UNSIGNED) + 1",
				$name
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- expiry bookkeeping.
		$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no') ON DUPLICATE KEY UPDATE option_value = %s", $timeout, (string) $expires, (string) $expires ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- reading the counter for this login only.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name ) );
	}

	private function attemptsKey( string $token ): string {
		return 'dfence_2fa_attempts_' . hash( 'sha256', $token );
	}

	private function destroyPending( string $token ): void {
		delete_transient( $this->pendingKey( $token ) );
		if ( ! headers_sent() ) {
			setcookie( self::COOKIE, '', [ 'expires' => $this->now() - 3600, 'path' => defined( 'COOKIEPATH' ) && '' !== COOKIEPATH ? COOKIEPATH : '/' ] );
		}
	}

	private function pendingKey( string $token ): string {
		return 'dfence_2fa_' . hash( 'sha256', $token );
	}

	private function redirectToLogin( string $error ): void {
		wp_safe_redirect( add_query_arg( 'sp_totp_error', $error, wp_login_url() ) );
		exit;
	}

	private function renderCodePage( array $pending, string $message ): void {
		$token = isset( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- embedded as escaped attribute.
		$token = preg_replace( '/[^a-f0-9]/', '', $token ) ?? '';
		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'X-Frame-Options: DENY' );
		header( 'X-Content-Type-Options: nosniff' );
		$error = isset( $_GET['sp_totp_error'] ) ? sanitize_key( wp_unslash( $_GET['sp_totp_error'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		if ( '' === $message && 'locked' === $error ) {
			$message = __( 'Too many incorrect codes. Sign in again to start over.', 'dfence' );
		}
		?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?php echo esc_html__( 'Two-factor login', 'dfence' ); ?></title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;margin:0;padding:8vh 16px;color:#111827}
.sp2fa{max-width:360px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:32px;box-shadow:0 1px 3px rgba(15,23,42,.08)}
h1{font-size:20px;margin:0 0 8px}p{font-size:14px;line-height:1.5}
label{display:block;font-weight:600;margin:20px 0 6px;font-size:13px}
input[type=text]{width:100%;padding:10px;font-size:20px;letter-spacing:4px;text-align:center;border:1px solid #cbd5e1;border-radius:6px;box-sizing:border-box}
input[type=text]:focus{border-color:#059669;box-shadow:0 0 0 3px rgba(5,150,105,.25);outline:none}
button{margin-top:18px;width:100%;padding:10px 16px;background:#059669;color:#fff;border:0;border-radius:6px;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:#047857}
.sp2fa-error{background:#fef2f2;border-left:4px solid #dc2626;padding:10px 12px;font-size:13px;margin:16px 0}
.sp2fa-hint{color:#64748b;font-size:12px;margin-top:16px}
</style>
</head>
<body>
<main class="sp2fa">
<h1><?php echo esc_html__( 'Two-factor login', 'dfence' ); ?></h1>
<p><?php echo esc_html__( 'Enter the six-digit code from your authenticator app, or one of your recovery codes.', 'dfence' ); ?></p>
<?php if ( '' !== $message ) : ?>
<div class="sp2fa-error"><?php echo esc_html( $message ); ?></div>
<?php endif; ?>
<form method="post" action="<?php echo esc_url( wp_login_url() ); ?>">
<?php wp_nonce_field( 'dfence_totp' ); ?>
<input type="hidden" name="sp_totp_token" value="<?php echo esc_attr( $token ); ?>">
<label for="sp_totp_code"><?php echo esc_html__( 'Authentication code', 'dfence' ); ?></label>
<input id="sp_totp_code" name="sp_totp_code" type="text" inputmode="numeric" autocomplete="one-time-code" autofocus required>
<button type="submit"><?php echo esc_html__( 'Continue', 'dfence' ); ?></button>
</form>
<p class="sp2fa-hint"><?php echo esc_html__( 'Codes are single-use and expire after 30 seconds.', 'dfence' ); ?></p>
</main>
</body>
</html>
		<?php
	}

	public function enrollmentNotice(): void {
		if ( self::globallyDisabled() || ! $this->policyEnabled() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$userId = get_current_user_id();
		if ( $this->isEnrolled( $userId ) ) {
			return;
		}
		// Dismissible (guidelines §11): snoozed for 30 days per user.
		$snoozeUntil = (int) get_user_meta( $userId, self::META_NOTICE_SNOOZE, true );
		if ( $snoozeUntil > $this->now() ) {
			return;
		}
		$dismissUrl = wp_nonce_url(
			add_query_arg(
				[
					'action'         => 'dfence_2fa',
					'sp_2fa_action'  => 'snooze_notice',
					'user_id'        => $userId,
				],
				admin_url( 'admin-post.php' )
			),
			'dfence_2fa'
		);
		echo '<div class="notice notice-warning is-dismissible"><p>'
			. esc_html__( 'Dfence: two-factor login is required for administrators on this site. Enroll your account to keep signing in without interruption.', 'dfence' )
			. ' <a href="' . esc_url( admin_url( 'profile.php#dfence-2fa' ) ) . '">' . esc_html__( 'Set it up', 'dfence' ) . '</a>'
			. ' · <a href="' . esc_url( $dismissUrl ) . '">' . esc_html__( 'Remind me later', 'dfence' ) . '</a></p></div>';
	}

	/** XML-RPC, REST, cron, WP-CLI and AJAX cannot answer a TOTP prompt. */
	private static function isProgrammaticRequest(): bool {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return true;
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return true;
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return true;
		}
		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return true;
		}
		return false;
	}

	private function now(): int {
		return time();
	}
}
