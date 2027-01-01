<?php
/**
 * Challenge verification endpoint (CHALLENGE-SYSTEM §2/§7).
 * Separate rate limits apply at the routing layer (M4 limiter
 * profiles); this handler only: validates input shape, delegates
 * to ChallengeManager (MAC/host/expiry/attempts/replay/PoW),
 * responds JSON, sets the verification cookie on success.
 * Never logs tokens or nonces.
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class ChallengeController {

	/** @var callable(): array{token: string, nonce: string, host: string, is_https: bool, captcha_token: string} */
	private $inputProvider;

	/** @var callable(string, int, array<string, string>, string): void */
	private $responder;

	/** @var callable(string, string, string): bool */
	private $captchaVerifier;

	/**
	 * @param null|callable(): array{token: string, nonce: string, host: string, is_https: bool, captcha_token: string} $inputProvider
	 * @param null|callable(string, int, array<string, string>, string): void $responder
	 *        (body, status, headers, cookieHeader) => void
	 * @param null|callable(string, string, string): bool $captchaVerifier
	 *        (provider, secret, token) => verified; production passes CaptchaVerifier::verify().
	 */
	public function __construct(
		private readonly ChallengeManager $manager,
		?callable $inputProvider = null,
		?callable $responder = null,
		?callable $captchaVerifier = null,
		private readonly string $captchaSecret = '',
	) {
		$this->inputProvider = $inputProvider ?? static function (): array {
			$token = isset( $_POST['token'] ) && is_string( $_POST['token'] ) ? wp_unslash( $_POST['token'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Missing -- anonymous visitor endpoint; CSRF defense is the HMAC-signed single-use token verified in the manager, shape-checked in handle().
			$nonce = isset( $_POST['nonce'] ) && is_string( $_POST['nonce'] ) ? wp_unslash( $_POST['nonce'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Missing -- as above (bounded length + format-checked in manager).
			$host  = isset( $_SERVER['HTTP_HOST'] ) && is_string( $_SERVER['HTTP_HOST'] )
				? strtolower( (string) preg_replace( '/:\d+$/', '', sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) ) ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized + host-compared inside MAC.
				: '';
			$httpsFlag = isset( $_SERVER['HTTPS'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTPS'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- unslashed + sanitized here.
			$protoFlag = isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- as above.
			$isHttps = 'on' === strtolower( $httpsFlag ) || 'https' === strtolower( $protoFlag );
			$captchaToken = '';
			foreach ( [ 'cf-turnstile-response', 'g-recaptcha-response', 'h-captcha-response' ] as $field ) {
				if ( isset( $_POST[ $field ] ) && is_string( $_POST[ $field ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- visitor endpoint; token verified server-side next.
					$candidate = wp_unslash( $_POST[ $field ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Missing -- verified server-side next.
					if ( is_string( $candidate ) && '' !== $candidate && strlen( $candidate ) <= 4096 ) {
						$captchaToken = $candidate;
						break;
					}
				}
			}
			return [ 'token' => $token, 'nonce' => $nonce, 'host' => $host, 'is_https' => $isHttps, 'captcha_token' => $captchaToken ];
		};
		$this->captchaVerifier = $captchaVerifier ?? static fn ( string $provider, string $secret, string $token ): bool => false;
		$this->responder = $responder ?? static function ( string $body, int $status, array $headers, string $cookieHeader ): void {
			foreach ( $headers as $name => $value ) {
				header( $name . ': ' . $value, true, $status );
			}
			if ( '' !== $cookieHeader ) {
				header( 'Set-Cookie: ' . $cookieHeader, false );
			}
			echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON built from fixed codes + sanitized path.
			exit;
		};
	}

	public function handle(): void {
		$input = ( $this->inputProvider )();
		$token = (string) ( $input['token'] ?? '' );
		$nonce = (string) ( $input['nonce'] ?? '' );
		$host  = (string) ( $input['host'] ?? '' );

		if ( '' === $token || '' === $nonce || '' === $host || strlen( $token ) > 4096 || strlen( $nonce ) > 32 ) {
			$this->respond( [ 'ok' => false, 'error' => 'invalid_request' ], 400, '' );
			return;
		}

		$result = $this->manager->verify(
			$token,
			$nonce,
			$host,
			(string) ( $input['captcha_token'] ?? '' ),
			$this->captchaVerifier,
			$this->captchaSecret
		);
		if ( ! $result['ok'] ) {
			// Plain visitor-safe messages; error codes stay internal.
			$this->respond( [ 'ok' => false, 'error' => 'verification_failed' ], 403, '' );
			return;
		}

		$cookieHeader = $this->manager->cookieHeader(
			$result['cookie'],
			(bool) ( $input['is_https'] ?? false ),
			isset( $result['cookie_ttl'] ) ? (int) $result['cookie_ttl'] : null
		);
		$this->respond(
			[ 'ok' => true, 'return_to' => $result['return_to'] ],
			200,
			$cookieHeader
		);
	}

	/** @param array<string, mixed> $payload */
	private function respond( array $payload, int $status, string $cookieHeader ): void {
		$body    = (string) json_encode( $payload );
		$headers = [
			'Content-Type'  => 'application/json',
			'Cache-Control' => 'no-store, private',
		];
		( $this->responder )( $body, $status, $headers, $cookieHeader );
	}
}
