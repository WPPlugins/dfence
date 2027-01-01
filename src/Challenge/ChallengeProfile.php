<?php
/**
 * Advanced challenge profile (FREEMIUM §3.4, Pro:
 * `challenge.profiles_advanced`). Per-rule tuning of the standard
 * challenge: proof-of-work difficulty, challenge TTL, verification
 * cookie lifetime, and attempt cap. Every value is CLAMPED to a
 * safe range before use — a profile can raise automation cost or
 * shorten lifetimes, never create an unbounded or weaker-than-floor
 * challenge (difficulty floor 4 bits, cookie floor 60s).
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class ChallengeProfile {

	/** Known profile keys (unknown keys are rejected at save time). */
	public const KEYS = [ 'difficulty_bits', 'ttl_seconds', 'cookie_ttl', 'max_attempts', 'captcha_provider' ];

	/**
	 * @param array<string, mixed> $raw
	 * @return array<string, int>
	 */
	public static function sanitize( array $raw ): array {
		$out = [];
		if ( isset( $raw['difficulty_bits'] ) ) {
			$out['difficulty_bits'] = max( 4, min( 20, (int) $raw['difficulty_bits'] ) );
		}
		if ( isset( $raw['ttl_seconds'] ) ) {
			$out['ttl_seconds'] = max( 30, min( 900, (int) $raw['ttl_seconds'] ) );
		}
		if ( isset( $raw['cookie_ttl'] ) ) {
			$out['cookie_ttl'] = max( 60, min( 86400, (int) $raw['cookie_ttl'] ) );
		}
		if ( isset( $raw['max_attempts'] ) ) {
			$out['max_attempts'] = max( 1, min( 10, (int) $raw['max_attempts'] ) );
		}
		if ( isset( $raw['captcha_provider'] ) && is_string( $raw['captcha_provider'] ) ) {
			$out['captcha_provider'] = CaptchaProvider::normalize( $raw['captcha_provider'] );
		}
		return $out;
	}

	/**
	 * @param array<string, mixed> $raw
	 * @return string[]
	 */
	public static function unknownKeys( array $raw ): array {
		return array_values( array_diff( array_map( 'strval', array_keys( $raw ) ), self::KEYS ) );
	}
}
