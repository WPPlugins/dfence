<?php
/**
 * CAPTCHA providers (FREEMIUM §3.4, Pro: `challenge.captcha`).
 * Cloudflare Turnstile, Google reCAPTCHA, and hCaptcha behind one
 * seam. Site keys render in the page; secret keys are NEVER rendered
 * and only ever used server-side to verify a token.
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class CaptchaProvider {

	public const TURNSTILE = 'turnstile';
	public const RECAPTCHA = 'recaptcha';
	public const HCAPTCHA  = 'hcaptcha';

	public const PROVIDERS = [ self::TURNSTILE, self::RECAPTCHA, self::HCAPTCHA ];

	/**
	 * Provider endpoints. The widget scripts are loaded from the
	 * providers' own CDNs by design — that is how Turnstile /
	 * reCAPTCHA / hCaptcha work; there is no self-hosted equivalent.
	 * This is a documented external service (readme.txt lists each
	 * provider's terms and privacy policy).
	 *
	 * @return array{script: string, field: string, verify_url: string}
	 */
	public static function config( string $provider ): array {
		// The provider's own widget script is the documented external
		// service (Guideline 6) -- a CAPTCHA cannot work without it.
		// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- required third-party CAPTCHA widget.
		return match ( $provider ) {
			self::TURNSTILE => [
				'script'     => 'https://challenges.cloudflare.com/turnstile/v0/api.js',
				'field'      => 'cf-turnstile-response',
				'verify_url' => 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
			],
			self::RECAPTCHA => [
				'script'     => 'https://www.google.com/recaptcha/api.js',
				'field'      => 'g-recaptcha-response',
				'verify_url' => 'https://www.google.com/recaptcha/api/siteverify',
			],
			default => [
				'script'     => 'https://js.hcaptcha.com/1/api.js',
				'field'      => 'h-captcha-response',
				'verify_url' => 'https://hcaptcha.com/siteverify',
			],
		};
		// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
	}

	public static function normalize( string $provider ): string {
		return in_array( $provider, self::PROVIDERS, true ) ? $provider : self::TURNSTILE;
	}

	/** Widget markup (site key only — never a secret). */
	public static function widget( string $provider, string $siteKey ): string {
		$provider = self::normalize( $provider );
		$key      = htmlspecialchars( $siteKey, ENT_QUOTES, 'UTF-8' );
		return match ( $provider ) {
			self::RECAPTCHA => '<div class="g-recaptcha" data-sitekey="' . $key . '"></div>',
			self::HCAPTCHA  => '<div class="h-captcha" data-sitekey="' . $key . '"></div>',
			default         => '<div class="cf-turnstile" data-sitekey="' . $key . '"></div>',
		};
	}

	/** @param array<string, mixed> $response Decoded verify payload. */
	public static function isSuccess( string $provider, array $response, bool $allowMissingScore = false ): bool {
		$success = ! empty( $response['success'] );
		if ( ! $success ) {
			return false;
		}
		// reCAPTCHA v3 score (when present) must clear a conservative floor.
		if ( self::RECAPTCHA === $provider && isset( $response['score'] ) && ! $allowMissingScore ) {
			return (float) $response['score'] >= 0.5;
		}
		return true;
	}
}
