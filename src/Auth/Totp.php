<?php
/**
 * TOTP (RFC 6238) primitives — pure PHP, no WordPress dependency.
 *
 * Kept separate from the login/enrollment flow so every value-level
 * rule (base32, window, replay, recovery hashing) is unit-testable
 * without a WordPress bootstrap.
 *
 * Security notes:
 * - Codes are compared with hash_equals (constant time).
 * - Verification accepts ±1 time step only, and the caller persists
 *   the accepted step so the same code can never be reused (replay).
 * - Recovery codes are hashed with a keyed HMAC; the plaintext is
 *   never stored. Callers must delete a hash after use.
 *
 * @package Dfence\Auth
 */

declare(strict_types=1);

namespace Dfence\Auth;

final class Totp {

	public const PERIOD = 30;

	/** Time steps accepted either side of the current one. */
	public const WINDOW = 1;

	private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/** Unambiguous alphabet for human-typed recovery codes. */
	private const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

	/** New base32 secret from CSPRNG bytes (default 160 bits). */
	public static function generateSecret( int $bytes = 20 ): string {
		return self::base32Encode( random_bytes( max( 10, $bytes ) ) );
	}

	public static function base32Encode( string $raw ): string {
		if ( '' === $raw ) {
			return '';
		}
		$bits  = '';
		$out   = '';
		$bytes = strlen( $raw );
		for ( $i = 0; $i < $bytes; $i++ ) {
			$bits .= str_pad( decbin( ord( $raw[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$chunk = str_pad( $chunk, 5, '0', STR_PAD_RIGHT );
			$out  .= self::BASE32_ALPHABET[ bindec( $chunk ) ];
		}
		return $out;
	}

	/** Decode a base32 secret; returns null for invalid input. */
	public static function base32Decode( string $encoded ): ?string {
		$clean = strtoupper( preg_replace( '/[\s=_-]+/', '', $encoded ) ?? '' );
		if ( '' === $clean ) {
			return null;
		}
		$bits = '';
		$len  = strlen( $clean );
		for ( $i = 0; $i < $len; $i++ ) {
			$pos = strpos( self::BASE32_ALPHABET, $clean[ $i ] );
			if ( false === $pos ) {
				return null;
			}
			$bits .= str_pad( decbin( $pos ), 5, '0', STR_PAD_LEFT );
		}
		$raw = '';
		foreach ( str_split( $bits, 8 ) as $byte ) {
			if ( strlen( $byte ) === 8 ) {
				$raw .= chr( bindec( $byte ) );
			}
		}
		return '' === $raw ? null : $raw;
	}

	/** Time step for a unix timestamp. */
	public static function step( int $timestamp, int $period = self::PERIOD ): int {
		return (int) floor( $timestamp / max( 1, $period ) );
	}

	/** Counter-based HMAC code (RFC 4226). */
	public static function hotp( string $secret, int $counter, int $digits = 6 ): string {
		$raw = self::base32Decode( $secret );
		if ( null === $raw ) {
			return '';
		}
		$binary = pack( 'N2', 0, $counter );
		$hash   = hash_hmac( 'sha1', $binary, $raw, true );
		$offset = ord( $hash[ strlen( $hash ) - 1 ] ) & 0x0F;
		$value  = (
			( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 ) |
			( ( ord( $hash[ $offset + 1 ] ) & 0xFF ) << 16 ) |
			( ( ord( $hash[ $offset + 2 ] ) & 0xFF ) << 8 ) |
			( ord( $hash[ $offset + 3 ] ) & 0xFF )
		);
		$mod = (int) ( 10 ** max( 6, min( 8, $digits ) ) );
		return str_pad( (string) ( $value % $mod ), $digits, '0', STR_PAD_LEFT );
	}

	public static function code( string $secret, int $timestamp, int $digits = 6, int $period = self::PERIOD ): string {
		return self::hotp( $secret, self::step( $timestamp, $period ), $digits );
	}

	/**
	 * Verify a submitted code against a secret.
	 *
	 * @param string   $secret    Base32 secret.
	 * @param string   $submitted User-supplied code (spaces/dashes tolerated).
	 * @param int      $timestamp Current unix time.
	 * @param int|null $lastStep  Highest step already accepted (replay guard).
	 * @return array{valid: bool, step: int}
	 */
	public static function verify( string $secret, string $submitted, int $timestamp, ?int $lastStep = null, int $digits = 6, int $period = self::PERIOD ): array {
		$code = preg_replace( '/\D+/', '', $submitted ) ?? '';
		$fail = [ 'valid' => false, 'step' => 0 ];
		if ( strlen( $code ) !== $digits ) {
			return $fail;
		}
		$secret = strtoupper( preg_replace( '/[\s=_-]+/', '', $secret ) ?? '' );
		if ( '' === $secret ) {
			return $fail;
		}
		$current = self::step( $timestamp, $period );
		for ( $offset = -self::WINDOW; $offset <= self::WINDOW; $offset++ ) {
			$step = $current + $offset;
			if ( $step < 0 ) {
				continue;
			}
			if ( null !== $lastStep && $step <= $lastStep ) {
				continue;
			}
			$expected = self::hotp( $secret, $step, $digits );
			if ( '' !== $expected && hash_equals( $expected, $code ) ) {
				return [ 'valid' => true, 'step' => $step ];
			}
		}
		return $fail;
	}

	/** otpauth:// URI for manual entry in any authenticator app. */
	public static function provisioningUri( string $secret, string $account, string $issuer ): string {
		$label = rawurlencode( $issuer ) . ':' . rawurlencode( $account );
		return 'otpauth://totp/' . $label . '?' . http_build_query(
			[
				'secret'    => $secret,
				'issuer'    => $issuer,
				'algorithm' => 'SHA1',
				'digits'    => 6,
				'period'    => self::PERIOD,
			],
			'',
			'&',
			PHP_QUERY_RFC3986
		);
	}

	/**
	 * Eight single-use recovery codes, formatted "XXXXX-XXXXX".
	 *
	 * @return string[]
	 */
	public static function generateRecoveryCodes( int $count = 8 ): array {
		$codes = [];
		$max   = strlen( self::RECOVERY_ALPHABET ) - 1;
		while ( count( $codes ) < $count ) {
			$code = '';
			for ( $i = 0; $i < 10; $i++ ) {
				$code .= self::RECOVERY_ALPHABET[ random_int( 0, $max ) ];
			}
			$formatted = substr( $code, 0, 5 ) . '-' . substr( $code, 5 );
			$codes[ $formatted ] = true;
		}
		return array_keys( $codes );
	}

	/** Normalise a human-typed recovery code. */
	public static function normalizeRecovery( string $code ): string {
		return strtoupper( preg_replace( '/[^A-Za-z0-9]+/', '', $code ) ?? '' );
	}

	/** Keyed hash for storage (plaintext recovery codes never persist). */
	public static function hashRecovery( string $code, string $key ): string {
		return hash_hmac( 'sha256', self::normalizeRecovery( $code ), $key );
	}

	/**
	 * Constant-time check of a submitted recovery code against stored hashes.
	 *
	 * @param string[] $hashes
	 */
	public static function verifyRecovery( string $code, array $hashes, string $key ): ?string {
		$candidate = self::hashRecovery( $code, $key );
		foreach ( $hashes as $hash ) {
			if ( is_string( $hash ) && '' !== $hash && hash_equals( $hash, $candidate ) ) {
				return $hash;
			}
		}
		return null;
	}
}
