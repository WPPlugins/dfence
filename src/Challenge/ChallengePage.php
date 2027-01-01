<?php
/**
 * Visitor challenge page (CHALLENGE-SYSTEM §6, UI-UX §7).
 * Calm, one explanation, one action, visible status, retry path.
 * Accessible: semantic structure, aria-live status, keyboard-
 * operable button, prefers-reduced-motion honored, >=44px targets,
 * no-JS fallback message (never a fake verified state).
 * No internals: no scores, rules, IPs, or bot verdicts.
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class ChallengePage {

	/**
	 * Verification endpoint. MUST match the hook registered in
	 * Plugin::boot(): admin_post[_nopriv]_dfence_challenge_verify.
	 * (The original page posted to admin-ajax, where no handler
	 * existed — verification always failed; fixed in M10.1 and
	 * covered by ChallengePageTest.)
	 */
	public static function verifyEndpoint(): string {
		if ( function_exists( 'admin_url' ) ) {
			return admin_url( 'admin-post.php?action=dfence_challenge_verify' );
		}
		return '/wp-admin/admin-post.php?action=dfence_challenge_verify';
	}

	/**
	 * @param array{challenge_id: string, token: string, difficulty: int, expires_at: int, captcha_provider?: string, captcha_method?: string} $challenge
	 * @param array{endpoint?: string, site_name?: string, captcha_site_key?: string} $options
	 */
	public static function render( array $challenge, array $options = [] ): string {
		$endpoint   = (string) ( $options['endpoint'] ?? self::verifyEndpoint() );
		$siteName   = (string) ( $options['site_name'] ?? 'This site' );
		$token      = (string) $challenge['token'];
		$difficulty = (int) $challenge['difficulty'];
		$captchaProvider = isset( $challenge['captcha_provider'] ) ? (string) $challenge['captcha_provider'] : '';
		$captchaMethod   = isset( $challenge['captcha_method'] ) ? (string) $challenge['captcha_method'] : '';
		$captchaSiteKey  = (string) ( $options['captcha_site_key'] ?? '' );

		// Token/challenge values are hex/b64url by construction; still
		// attribute-escape defensively. No user data reaches this page.
		$esc = static fn ( string $v ): string => htmlspecialchars( $v, ENT_QUOTES, 'UTF-8' );

		// PoW solver lives in assets/js/dfence-challenge.js (M15:
		// extracted from the former inline heredoc so the page carries
		// no inline script). Emitted via the WP enqueue API (M17) so
		// the standalone page carries no literal script tags in the
		// WordPress runtime path.
		$scriptUrl = function_exists( 'plugins_url' )
			? plugins_url( 'assets/js/dfence-challenge.js', DFENCE_FILE )
			: '/wp-content/plugins/dfence/assets/js/dfence-challenge.js';

		$needsPow = '' === $captchaProvider || 'also_pow' === $captchaMethod;
		$hasCaptcha = '' !== $captchaProvider && '' !== $captchaSiteKey;
		$head = '<meta name="viewport" content="width=device-width, initial-scale=1">'
			. '<meta name="robots" content="noindex">';
		if ( $hasCaptcha ) {
			$cfg  = CaptchaProvider::config( $captchaProvider );
			$head .= self::scriptTag( 'dfence-captcha-widget', (string) $cfg['script'], true );
		}
		$widget = $hasCaptcha ? CaptchaProvider::widget( $captchaProvider, $captchaSiteKey ) : '';
		$captchaField = $hasCaptcha ? CaptchaProvider::config( $captchaProvider )['field'] : '';

		return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
			. $head
			. '<title>Please verify you are a browser</title></head>'
			. '<body style="font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;line-height:1.55;color:#1d2327">'
			. '<main>'
			. '<h1 style="font-size:22px">Please verify you are a browser</h1>'
			. '<p>Your request needs a quick check before we load this page on ' . $esc( $siteName ) . '.</p>'
			. '<p id="sp-status" role="status" aria-live="polite">Press the button to complete the check.</p>'
			. ( $hasCaptcha ? '<div style="margin:12px 0">' . $widget . '</div>' : '' )
			. '<button id="sp-verify" type="button" data-token="' . $esc( $token ) . '" data-cid="' . $esc( (string) $challenge['challenge_id'] ) . '" data-difficulty="' . $difficulty . '" data-endpoint="' . $esc( $endpoint ) . '" data-needs-pow="' . ( $needsPow ? '1' : '0' ) . '" data-captcha-field="' . $esc( $captchaField ) . '" style="min-height:44px;padding:0 22px;font-size:16px;font-weight:600;border-radius:6px;border:1px solid #0f766e;background:#0f766e;color:#ffffff;cursor:pointer">Verify</button>'
			. '<noscript><p>JavaScript is needed to complete this check. Please enable JavaScript and reload this page, or contact the site owner for help.</p></noscript>'
			. '</main>'
			. '<style>@media (prefers-reduced-motion: reduce){*{animation:none!important;transition:none!important}}</style>'
			. self::scriptTag( 'dfence-challenge', $scriptUrl, false )
			. '</body></html>';
	}

	/**
	 * Emit a script tag for the standalone challenge document.
	 *
	 * This page is a complete HTML document emitted mid-request by
	 * ResponseEmitter — there is no wp_head queue to register into,
	 * and registering/enqueueing at this point makes WordPress print
	 * `_doing_it_wrong` notices to output, which flushes headers
	 * before the emitter can send its 403 (verified live, 0.8.0 GUI
	 * test: challenge decision correct, response degraded to the
	 * theme 404). A literal tag is therefore deliberate here; the
	 * solver is a bundled local asset (no dependencies/localization),
	 * and the CAPTCHA widget is the provider's own script, loaded
	 * only when an admin configured that provider (premium).
	 */
	private static function scriptTag( string $handle, string $src, bool $defer ): string {
		$attrs = $defer ? ' async defer' : '';
		$esc   = static fn ( string $v ): string => htmlspecialchars( $v, ENT_QUOTES, 'UTF-8' );
		return '<script' . $attrs . ' src="' . $esc( $src ) . '"></script>'; // phpcs:ignore WordPress.WP.EnqueuedResources.NonEnqueuedScript -- standalone mid-request document; enqueue API cannot run here (see docblock).
	}
}
