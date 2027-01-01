<?php
/**
 * HMAC token signing (CHALLENGE-SYSTEM §3).
 * Stateless payloads (challenge id, expiry, host binding) signed with
 * a versioned server key. No secret ever reaches JavaScript.
 * Verification is constant-time; expiry and host are inside the MAC,
 * so tampering with either fails closed.
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class TokenSigner {

	/** Key rotation: bump version by adding a key; old keys verify. */
	public const KEY_VERSION = 1;

	/**
	 * @param array<int, string> $keys Version => raw secret.
	 */
	public function __construct(
		private readonly array $keys,
	) {
		if ( [] === $keys ) {
			throw new \InvalidArgumentException( 'TokenSigner requires at least one key.' );
		}
	}

	/** Sign payload claims; returns "v{ver}.{b64url(payload)}.{b64url(mac)}". */
	public function sign( array $claims ): string {
		$version = self::KEY_VERSION;
		$key     = $this->keys[ $version ] ?? array_values( $this->keys )[0];
		$payload = self::b64urlEncode( (string) json_encode( $claims ) );
		$mac     = hash_hmac( 'sha256', $version . '.' . $payload, (string) $key, true );
		return 'v' . $version . '.' . $payload . '.' . self::b64urlEncode( $mac );
	}

	/**
	 * Verify structure + MAC. Returns claims or null (never throws).
	 *
	 * @return array<string, mixed>|null
	 */
	public function verify( string $token ): ?array {
		$parts = explode( '.', $token );
		if ( 3 !== count( $parts ) ) {
			return null;
		}
		[ $verPart, $payloadB64, $macB64 ] = $parts;
		if ( ! str_starts_with( $verPart, 'v' ) ) {
			return null;
		}
		$version = (int) substr( $verPart, 1 );
		// Try the version's primary key first, then any additional
		// verify-only keys (M13: pre-upgrade per-blog cookies carry
		// v1 with the blog key while multisite signing uses the
		// network key at the same version). The MAC binds the token
		// version string, so each candidate is checked against it.
		$candidates = [];
		if ( isset( $this->keys[ $version ] ) ) {
			$candidates[] = (string) $this->keys[ $version ];
		}
		foreach ( $this->keys as $k ) {
			$candidates[] = (string) $k;
		}
		$verified = false;
		foreach ( array_unique( $candidates ) as $candidate ) {
			$expected = self::b64urlEncode( hash_hmac( 'sha256', $version . '.' . $payloadB64, $candidate, true ) );
			if ( hash_equals( $expected, $macB64 ) ) {
				$verified = true;
				break;
			}
		}
		if ( ! $verified ) {
			return null;
		}
		$json = self::b64urlDecode( $payloadB64 );
		if ( false === $json ) {
			return null;
		}
		$claims = json_decode( $json, true );
		return is_array( $claims ) ? $claims : null;
	}

	public static function b64urlEncode( string $raw ): string {
		return rtrim( strtr( base64_encode( $raw ), '+/', '-_' ), '=' );
	}

	public static function b64urlDecode( string $b64 ): string|false {
		$pad = strlen( $b64 ) % 4;
		if ( 0 !== $pad ) {
			$b64 .= str_repeat( '=', 4 - $pad );
		}
		return base64_decode( strtr( $b64, '-_', '+/' ), true );
	}
}
