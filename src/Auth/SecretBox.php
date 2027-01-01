<?php
/**
 * Small authenticated-encryption helper for secrets at rest.
 *
 * TOTP secrets must be recoverable to verify codes, so they cannot be
 * hashed — they are encrypted with a key derived from the site's
 * authentication salt. Sodium is used when available (bundled with
 * modern PHP); otherwise AES-256-GCM via openssl. If neither exists,
 * callers must refuse enrollment rather than store plaintext.
 *
 * Format: "s1:" . base64(nonce . ciphertext)   (sodium secretbox)
 *         "o1:" . base64(iv . tag . ciphertext) (openssl GCM)
 *
 * @package Dfence\Auth
 */

declare(strict_types=1);

namespace Dfence\Auth;

final class SecretBox {

	private const SODIUM_PREFIX  = 's1:';
	private const OPENSSL_PREFIX = 'o1:';
	private const OPENSSL_CIPHER = 'aes-256-gcm';

	public static function isAvailable(): bool {
		return function_exists( 'sodium_crypto_secretbox' ) || self::opensslAvailable();
	}

	public static function encrypt( string $plaintext, string $keyMaterial ): ?string {
		$key = hash( 'sha256', $keyMaterial, true );

		if ( function_exists( 'sodium_crypto_secretbox' ) ) {
			$nonce  = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$cipher = sodium_crypto_secretbox( $plaintext, $nonce, $key );
			return self::SODIUM_PREFIX . base64_encode( $nonce . $cipher );
		}

		if ( self::opensslAvailable() ) {
			$iv     = random_bytes( 12 );
			$tag    = '';
			$cipher = openssl_encrypt( $plaintext, self::OPENSSL_CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16 );
			if ( false === $cipher || strlen( $tag ) !== 16 ) {
				return null;
			}
			return self::OPENSSL_PREFIX . base64_encode( $iv . $tag . $cipher );
		}

		return null;
	}

	public static function decrypt( string $payload, string $keyMaterial ): ?string {
		$key = hash( 'sha256', $keyMaterial, true );

		if ( str_starts_with( $payload, self::SODIUM_PREFIX ) ) {
			if ( ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
				return null;
			}
			$raw = base64_decode( substr( $payload, strlen( self::SODIUM_PREFIX ) ), true );
			if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
				return null;
			}
			$nonce  = substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$cipher = substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$plain  = sodium_crypto_secretbox_open( $cipher, $nonce, $key );
			return false === $plain ? null : $plain;
		}

		if ( str_starts_with( $payload, self::OPENSSL_PREFIX ) ) {
			if ( ! self::opensslAvailable() ) {
				return null;
			}
			$raw = base64_decode( substr( $payload, strlen( self::OPENSSL_PREFIX ) ), true );
			if ( false === $raw || strlen( $raw ) <= 28 ) {
				return null;
			}
			$iv     = substr( $raw, 0, 12 );
			$tag    = substr( $raw, 12, 16 );
			$cipher = substr( $raw, 28 );
			$plain  = openssl_decrypt( $cipher, self::OPENSSL_CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag );
			return false === $plain ? null : $plain;
		}

		return null;
	}

	private static function opensslAvailable(): bool {
		return function_exists( 'openssl_encrypt' )
			&& in_array( self::OPENSSL_CIPHER, openssl_get_cipher_methods(), true );
	}
}
