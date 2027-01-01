<?php
/**
 * Server-side CAPTCHA verification (Turnstile / reCAPTCHA / hCaptcha).
 * The secret is read from the settings option (server-side only) and
 * is never rendered. A provider outage or missing secret fails CLOSED
 * as "not verified", never as a bypass.
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class CaptchaVerifier {

	/** @var callable(string, array<string, string>): array<string, mixed>|null */
	private $transport;

	/**
	 * @param null|callable(string, array<string, string>): array<string, mixed>|null $transport
	 *        (url, fields) => decoded JSON response (tests inject a fake).
	 */
	public function __construct( ?callable $transport = null ) {
		$this->transport = $transport ?? $this->defaultTransport();
	}

	/** Verify a token. $secret is server-side only. */
	public function verify( string $provider, string $secret, string $token, string $remoteIp = '' ): bool {
		if ( '' === $secret || '' === $token ) {
			return false;
		}
		$provider = CaptchaProvider::normalize( $provider );
		$config   = CaptchaProvider::config( $provider );

		$fields = [
			'secret'   => $secret,
			'response' => $token,
		];
		if ( '' !== $remoteIp ) {
			$fields['remoteip'] = $remoteIp;
		}

		try {
			$response = ( $this->transport )( $config['verify_url'], $fields );
		} catch ( \Throwable ) {
			return false;
		}
		if ( ! is_array( $response ) ) {
			return false;
		}
		return CaptchaProvider::isSuccess( $provider, $response );
	}

	/**
	 * Default HTTP transport: posts the token to the provider the admin
	 * chose (the only outbound request the plugin makes, and only when
	 * CAPTCHA is configured).
	 *
	 * @return callable(string, array<string, string>): (?array<string, mixed>)
	 */
	private function defaultTransport(): callable {
		return static function ( string $url, array $fields ): ?array {
			if ( ! function_exists( 'wp_remote_post' ) ) {
				return null;
			}
			$response = wp_remote_post(
				$url,
				[
					'body'    => $fields,
					'timeout' => 8,
				]
			);
			if ( is_wp_error( $response ) ) {
				return null;
			}
			$body = (string) wp_remote_retrieve_body( $response );
			$json = json_decode( $body, true );
			return is_array( $json ) ? $json : null;
		};
	}
}
