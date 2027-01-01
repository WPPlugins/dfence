<?php
/**
 * Trusted client IP resolution (SECURITY.md §5, ARCHITECTURE §7).
 * REMOTE_ADDR is the default peer. Forwarded headers are honored ONLY
 * when the connection peer is in the administrator-configured trusted
 * proxy list (exact IPs or CIDRs). Never trust Referer/UA as proof.
 *
 * @package Dfence\Firewall
 */

declare(strict_types=1);

namespace Dfence\Firewall;

final class TrustedProxyResolver {

	/** @param string[] $trustedProxies IPs or CIDRs, e.g. "203.0.113.0/24", "2001:db8::/32". */
	public function __construct(
		private readonly array $trustedProxies = [],
	) {}

	/**
	 * @param array<string, mixed> $server $_SERVER-like map.
	 */
	public function resolve( array $server ): string {
		$peer = isset( $server['REMOTE_ADDR'] ) && is_string( $server['REMOTE_ADDR'] )
			? trim( $server['REMOTE_ADDR'] )
			: '';
		if ( '' === $peer || false === filter_var( $peer, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		if ( ! $this->isTrustedPeer( $peer ) ) {
			return $peer;
		}
		// Peer is trusted: honor X-Forwarded-For (first valid hop wins),
		// then X-Real-IP. Each candidate is IP-validated.
		$forwarded = $server['HTTP_X_FORWARDED_FOR'] ?? null;
		if ( is_string( $forwarded ) && '' !== trim( $forwarded ) ) {
			foreach ( explode( ',', $forwarded ) as $candidate ) {
				$candidate = trim( $candidate );
				if ( false !== filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
					return $candidate;
				}
			}
		}
		$realIp = $server['HTTP_X_REAL_IP'] ?? null;
		if ( is_string( $realIp ) && false !== filter_var( trim( $realIp ), FILTER_VALIDATE_IP ) ) {
			return trim( $realIp );
		}
		return $peer;
	}

	public function isTrustedPeer( string $peer ): bool {
		foreach ( $this->trustedProxies as $range ) {
			if ( self::ipInRange( $peer, trim( (string) $range ) ) ) {
				return true;
			}
		}
		return false;
	}

	public static function ipInRange( string $ip, string $range ): bool {
		if ( ! str_contains( $range, '/' ) ) {
			return hash_equals( $ip, $range );
		}
		[ $network, $prefixStr ] = explode( '/', $range, 2 );
		if ( ! ctype_digit( $prefixStr ) ) {
			return false;
		}
		$prefix = (int) $prefixStr;
		$ipBin  = @inet_pton( $ip );
		$netBin = @inet_pton( $network );
		if ( false === $ipBin || false === $netBin || strlen( $ipBin ) !== strlen( $netBin ) ) {
			return false;
		}
		$bytes = intdiv( $prefix, 8 );
		$bits  = $prefix % 8;
		if ( $bytes > 0 && substr( $ipBin, 0, $bytes ) !== substr( $netBin, 0, $bytes ) ) {
			return false;
		}
		if ( 0 === $bits ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $bits ) ) & 0xFF;
		return ( ord( $ipBin[ $bytes ] ) & $mask ) === ( ord( $netBin[ $bytes ] ) & $mask );
	}
}
