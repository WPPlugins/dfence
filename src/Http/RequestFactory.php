<?php
/**
 * Builds an immutable RequestContext from superglobals (read-only).
 * WordPress-dependent bits (options) are isolated to settings().
 *
 * @package Dfence\Http
 */

declare(strict_types=1);

namespace Dfence\Http;

use Dfence\Firewall\TrustedProxyResolver;

final class RequestFactory {

	/** Allowlisted HTTP methods; anything else is bucketed as 'OTHER'. */
	private const KNOWN_METHODS = [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT' ];

	public static function fromGlobals(): RequestContext {
		$server = $_SERVER; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- read-only, validated below before use; never mutated.

		$method = isset( $server['REQUEST_METHOD'] ) && is_string( $server['REQUEST_METHOD'] )
			? strtoupper( trim( $server['REQUEST_METHOD'] ) )
			: 'GET';
		if ( ! in_array( $method, self::KNOWN_METHODS, true ) ) {
			$method = 'OTHER';
		}

		$uri      = isset( $server['REQUEST_URI'] ) && is_string( $server['REQUEST_URI'] ) ? $server['REQUEST_URI'] : '/';
		$rawPath  = (string) ( wp_parse_url( $uri, PHP_URL_PATH ) ?? '/' );
		$rawQuery = (string) ( wp_parse_url( $uri, PHP_URL_QUERY ) ?? '' );

		$normalized = RequestNormalizer::normalizePathAndQuery( $rawPath, $rawQuery );
		// Path and query names are attacker-controlled and reach event
		// storage: strip tags/control characters and invalid UTF-8 here,
		// where WordPress's sanitizers are available. The normalizer stays
		// WP-free (pure matching semantics); this is the storage bound.
		$normalized['path'] = self::cleanForStorage( $normalized['path'] );
		foreach ( $normalized['params'] as $name => $values ) {
			$clean = self::cleanForStorage( (string) $name );
			unset( $normalized['params'][ $name ] );
			$normalized['params'][ $clean ] = array_map( [ self::class, 'cleanForStorage' ], $values );
		}

		$headers = [];
		foreach ( $server as $key => $value ) {
			if ( is_string( $key ) && str_starts_with( $key, 'HTTP_' ) && is_string( $value ) ) {
				$name            = strtolower( str_replace( '_', '-', substr( $key, 5 ) ) );
				$headers[ $name ] = $value;
			}
		}

		$trusted = self::trustedProxiesSetting();
		$clientIp = ( new TrustedProxyResolver( $trusted ) )->resolve( $server );

		$siteHost = '';
		if ( isset( $server['HTTP_HOST'] ) && is_string( $server['HTTP_HOST'] ) ) {
			$rawHost  = function_exists( 'wp_unslash' ) ? wp_unslash( $server['HTTP_HOST'] ) : $server['HTTP_HOST']; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- unslashed here, then host-sanitized below.
			$siteHost = function_exists( 'sanitize_text_field' ) ? sanitize_text_field( $rawHost ) : trim( $rawHost );
		}

		$verifiedCookie = null;
		if ( isset( $_COOKIE['sp_verified'] ) && is_string( $_COOKIE['sp_verified'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- captured raw; treated as untrusted until HMAC verification in ChallengeManager; never output.
			$candidate = wp_unslash( $_COOKIE['sp_verified'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- see above.
			if ( is_string( $candidate ) && '' !== $candidate && strlen( $candidate ) <= 4096 ) {
				$verifiedCookie = $candidate;
			}
		}

		return new RequestContext(
			requestId: self::generateRequestId(),
			method: $method,
			path: $normalized['path'],
			queryParams: $normalized['params'],
			headers: $headers,
			clientIp: $clientIp,
			sourceClass: RequestNormalizer::classifySource( $headers['referer'] ?? null, $normalized['path'], $siteHost ),
			userAgentClass: RequestNormalizer::classifyUserAgent( $headers['user-agent'] ?? null ),
			requestType: RequestNormalizer::classifyRequestType( $normalized['path'] ),
			verifiedCookie: $verifiedCookie,
			bodySnippets: self::captureBodySnippets( $method, $headers ),
			countryCode: self::countryFor( $clientIp ),
		);
	}

	/**
	 * Bound an untrusted string before it is stored: valid UTF-8 only,
	 * no tags or control characters, capped at the query-value limit.
	 */
	public static function cleanForStorage( string $value ): string {
		$value = wp_check_invalid_utf8( $value, true );
		$value = sanitize_text_field( $value );
		return substr( $value, 0, RequestNormalizer::MAX_PARAM_BYTES );
	}

	/** Local GeoIP lookup (bundled table). '' on any failure — fail-open. */
	private static function countryFor( string $clientIp ): string {
		try {
			static $lookup = null;
			if ( null === $lookup ) {
				$lookup = new \Dfence\Geo\GeoIpCountryLookup();
			}
			return $lookup->countryFor( $clientIp );
		} catch ( \Throwable ) {
			return '';
		}
	}

	/**
	 * Bounded body inspection snippets (FR-07).
	 * Supported content types ONLY: application/x-www-form-urlencoded
	 * (from $_POST keys/values already parsed by PHP — no re-read) and
	 * application/json (bounded php://input read). Multipart/file
	 * uploads are NEVER inspected (uploads have their own validators)
	 * and the original body is never mutated or rewound-consumed.
	 *
	 * @param array<string, string> $headers
	 * @return string[]
	 */
	private static function captureBodySnippets( string $method, array $headers ): array {
		if ( ! in_array( $method, [ 'POST', 'PUT', 'PATCH' ], true ) ) {
			return [];
		}
		$contentType = strtolower( (string) ( $headers['content-type'] ?? '' ) );
		$snippets    = [];

		if ( str_contains( $contentType, 'application/x-www-form-urlencoded' ) ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification.Missing -- inspection copy only (request analysis, not form processing); values never logged/output; keys/values capped below.
			foreach ( $_POST as $values ) {
				foreach ( is_array( $values ) ? $values : [ $values ] as $value ) {
					if ( is_string( $value ) ) {
						$snippets[] = substr( $value, 0, 1024 );
					}
					if ( count( $snippets ) >= 20 ) {
						return $snippets;
					}
				}
			}
			return $snippets;
		}

		if ( str_contains( $contentType, 'application/json' ) ) {
			$raw = @file_get_contents( 'php://input', false, null, 0, 8192 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors -- bounded read; failure = no snippets (fail-open inspection).
			if ( is_string( $raw ) && '' !== $raw ) {
				$decoded = json_decode( $raw, true );
				if ( is_array( $decoded ) ) {
					$flat = self::flattenJsonValues( $decoded, 0 );
					foreach ( array_slice( $flat, 0, 20 ) as $value ) {
						$snippets[] = substr( $value, 0, 1024 );
					}
				}
			}
		}

		return $snippets;
	}

	/**
	 * Bounded DFS flattening of decoded JSON scalar values.
	 *
	 * @param array<mixed> $data
	 * @return string[]
	 */
	private static function flattenJsonValues( array $data, int $depth ): array {
		if ( $depth > 4 ) {
			return [];
		}
		$out = [];
		foreach ( $data as $value ) {
			if ( is_string( $value ) || is_numeric( $value ) ) {
				$out[] = (string) $value;
			} elseif ( is_array( $value ) ) {
				$out = array_merge( $out, self::flattenJsonValues( $value, $depth + 1 ) );
			}
			if ( count( $out ) >= 20 ) {
				break;
			}
		}
		return $out;
	}

	/** @return string[] */
	private static function trustedProxiesSetting(): array {
		if ( ! function_exists( 'get_option' ) ) {
			return [];
		}
		$settings = get_option( 'dfence_settings', [] );
		$blog = [];
		if ( is_array( $settings ) && isset( $settings['trusted_proxies'] ) && is_array( $settings['trusted_proxies'] ) ) {
			foreach ( $settings['trusted_proxies'] as $entry ) {
				if ( is_string( $entry ) && '' !== trim( $entry ) ) {
					$blog[] = trim( $entry );
				}
			}
		}
		return $blog;
	}

	private static function generateRequestId(): string {
		if ( function_exists( 'wp_unique_id' ) ) {
			return sprintf(
				'%08x-%04x-%04x-%04x-%012x',
				random_int( 0, 0xFFFFFFFF ),
				random_int( 0, 0xFFFF ),
				random_int( 0, 0xFFFF ),
				random_int( 0, 0xFFFF ),
				random_int( 0, 0xFFFFFFFFFFFF )
			);
		}
		$bytes = random_bytes( 16 );
		$bytes[6] = chr( ( ord( $bytes[6] ) & 0x0F ) | 0x40 );
		$bytes[8] = chr( ( ord( $bytes[8] ) & 0x3F ) | 0x80 );
		$hex = bin2hex( $bytes );
		return substr( $hex, 0, 8 ) . '-' . substr( $hex, 8, 4 ) . '-' . substr( $hex, 12, 4 )
			. '-' . substr( $hex, 16, 4 ) . '-' . substr( $hex, 20, 12 );
	}
}
