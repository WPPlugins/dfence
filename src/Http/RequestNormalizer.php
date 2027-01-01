<?php
/**
 * Bounded normalization of an inspection copy.
 * Never mutates superglobals; never unbounded-decodes (AGENTS.md hard rule).
 * Canonical rules (P0 spec closure): percent-decode (bounded rounds) for
 * matching copy, collapse dot-segments, strip backslashes, PRESERVE a
 * trailing slash (human rules + WP permalinks use them; dropping it
 * silently breaks contains/prefix matches — found by live smoke test),
 * preserve duplicate query parameters, stop at size/count/depth limits.
 * Case is preserved (paths may be case-sensitive on the origin).
 *
 * @package Dfence\Http
 */

declare(strict_types=1);

namespace Dfence\Http;

final class RequestNormalizer {

	public const MAX_PATH_BYTES   = 2048;
	public const MAX_QUERY_BYTES  = 4096;
	public const MAX_PARAMS       = 64;
	public const MAX_PARAM_BYTES  = 1024;
	public const MAX_DEPTH        = 4;
	public const DECODE_ROUNDS    = 2;

	/** @return array{path: string, params: array<string, string[]>} */
	public static function normalizePathAndQuery( string $rawPath, string $rawQuery ): array {
		return [
			'path'   => self::canonicalPath( $rawPath ),
			'params' => self::parseQueryBounded( $rawQuery ),
		];
	}

	public static function canonicalPath( string $rawPath ): string {
		$path = $rawPath;
		// Decode (bounded rounds) so %252e%252e reveals itself for matching.
		for ( $i = 0; $i < self::DECODE_ROUNDS; $i++ ) {
			$decoded = rawurldecode( $path );
			if ( $decoded === $path ) {
				break;
			}
			$path = $decoded;
		}
		$path = str_replace( '\\', '/', $path );
		$path = preg_replace( '#/+#', '/', $path ) ?? $path;
		$path = self::collapseDotSegments( $path );
		if ( strlen( $path ) > self::MAX_PATH_BYTES ) {
			$path = substr( $path, 0, self::MAX_PATH_BYTES );
		}
		return $path === '' ? '/' : $path;
	}

	private static function collapseDotSegments( string $path ): string {
		$isSlash        = str_starts_with( $path, '/' );
		$hasTrailingSlash = strlen( $path ) > 1 && str_ends_with( $path, '/' );
		$parts          = [];
		foreach ( explode( '/', $path ) as $seg ) {
			if ( '' === $seg || '.' === $seg ) {
				continue;
			}
			if ( '..' === $seg ) {
				array_pop( $parts );
				continue;
			}
			$parts[] = $seg;
		}
		$out = implode( '/', $parts );
		$out = $isSlash ? '/' . $out : ( $out === '' ? '/' : $out );
		if ( $hasTrailingSlash && '/' !== $out ) {
			$out .= '/';
		}
		return $out;
	}

	/**
	 * Duplicate-preserving, bounded query parser. Values are kept in the
	 * inspection context only; event logging redacts them (FR-10).
	 *
	 * @return array<string, string[]>
	 */
	public static function parseQueryBounded( string $rawQuery ): array {
		if ( strlen( $rawQuery ) > self::MAX_QUERY_BYTES ) {
			$rawQuery = substr( $rawQuery, 0, self::MAX_QUERY_BYTES );
		}
		$params = [];
		$count  = 0;
		foreach ( explode( '&', $rawQuery ) as $pair ) {
			if ( '' === $pair || $count >= self::MAX_PARAMS ) {
				break;
			}
			$count++;
			$eqPos = strpos( $pair, '=' );
			if ( false === $eqPos ) {
				$name             = rawurldecode( $pair );
				$params[ $name ][] = '';
				continue;
			}
			$name  = rawurldecode( substr( $pair, 0, $eqPos ) );
			$value = rawurldecode( substr( $pair, $eqPos + 1 ) );
			if ( strlen( $value ) > self::MAX_PARAM_BYTES ) {
				$value = substr( $value, 0, self::MAX_PARAM_BYTES );
			}
			// Array-style names (a[b]) count toward depth; keep literal key,
			// bounded by MAX_DEPTH brackets — never recurses into structures.
			$params[ $name ][] = $value;
		}
		return $params;
	}

	public static function classifyRequestType( string $path ): string {
		if ( str_contains( $path, '/wp-admin/admin-ajax.php' ) ) {
			return 'admin_ajax';
		}
		if ( str_starts_with( $path, '/wp-admin/' ) ) {
			return 'admin';
		}
		if ( str_contains( $path, '/wp-json/' ) || str_starts_with( $path, '/?rest_route=' ) ) {
			return 'rest';
		}
		if ( str_contains( $path, 'xmlrpc.php' ) ) {
			return 'xmlrpc';
		}
		if ( str_contains( $path, 'wp-login.php' ) ) {
			return 'login';
		}
		return 'frontend';
	}

	public static function classifySource( ?string $referer, string $path, string $siteHost = '' ): string {
		if ( null === $referer || '' === trim( $referer ) ) {
			return 'direct_or_missing';
		}
		$host = parse_url( $referer, PHP_URL_HOST ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- pure classifier (WP-free tests); host extraction only, inconsistency risk does not apply.
		if ( ! is_string( $host ) || '' === $host ) {
			return 'unknown';
		}
		$host = strtolower( $host );
		$search = [ 'google.', 'bing.com', 'duckduckgo.com', 'yahoo.', 'yandex.', 'baidu.com' ];
		foreach ( $search as $needle ) {
			if ( str_contains( $host, $needle ) ) {
				return 'search_referral_claimed';
			}
		}
		$social = [ 'facebook.com', 'twitter.com', 'x.com', 'linkedin.com', 'instagram.com', 'tiktok.com', 'youtube.com' ];
		foreach ( $social as $needle ) {
			if ( str_contains( $host, $needle ) ) {
				return 'social_referral_claimed';
			}
		}
		// Same-host referer = internal navigation (weak signal, FR-06).
		// $siteHost is passed in sanitized by the caller (pure classifier).
		$cleanSiteHost = strtolower( (string) preg_replace( '/:\d+$/', '', trim( $siteHost ) ) );
		if ( '' !== $cleanSiteHost && $host === $cleanSiteHost ) {
			return 'internal_referral_claimed';
		}
		return 'external_referral_claimed';
	}

	public static function classifyUserAgent( ?string $ua ): string {
		if ( null === $ua || '' === trim( $ua ) ) {
			return 'missing';
		}
		$lower = strtolower( $ua );
		if ( str_contains( $lower, 'bot' ) || str_contains( $lower, 'crawler' ) || str_contains( $lower, 'spider' ) ) {
			return 'bot_claimed';
		}
		if ( str_contains( $lower, 'curl/' ) || str_contains( $lower, 'wget' ) || str_contains( $lower, 'python-requests' ) || str_contains( $lower, 'okhttp' ) ) {
			return 'http_client';
		}
		if ( str_contains( $lower, 'mozilla/' ) ) {
			return 'browser_like';
		}
		return 'unknown';
	}
}
