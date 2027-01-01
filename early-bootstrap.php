<?php
/**
 * Early bootstrap guard (Phase 4, FREEMIUM §3.8 — Pro/Agency).
 *
 * This file is meant to be required BEFORE WordPress loads (e.g. in
 * wp-config.php) so a narrow, signed deny/rate subset can run ahead of
 * the full request pipeline. It is deliberately standalone: no
 * WordPress, no plugin classes, no database.
 *
 * Contract:
 *  - Reads a signed snapshot (JSON + HMAC) from the path in
 *    DFENCE_EARLY_CONFIG (wp-config) or the default
 *    wp-content/dfence-early.json.
 *  - Verifies HMAC-SHA256 with DFENCE_EARLY_KEY when configured;
 *    any failure (missing/invalid/expired) disables the layer — the
 *    main plugin keeps working with the early layer absent.
 *  - Only denies/rate-limits configured path prefixes; never blocks
 *    wp-admin or admin-ajax (same lockout safeguard as the plugin).
 *  - Rate limiting here is best-effort file state under sys temp;
 *    failures fail open (never break the request on a guard error).
 *
 * @package Dfence\EarlyBootstrap
 */

declare(strict_types=1);

// Direct-access guard: this file must run before WordPress loads
// (ABSPATH is not defined yet in the wp-config context), so the
// canonical ABSPATH check cannot apply. Exit only on direct web
// access to this file itself; requiring it from wp-config passes.
// This file runs before WordPress (required from wp-config), so ABSPATH
// may legitimately be undefined here. The guard exits for direct web
// access unless the file was explicitly required by the site owner.
// wp-config defines ABSPATH before requiring this file, so the canonical
// guard is safe there; direct web access (where ABSPATH is undefined) exits.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Load + verify the early snapshot. Returns null when disabled/invalid.
 *
 * @return array<string, mixed>|null
 */
function dfence_early_load(): ?array {
	$path = defined( 'DFENCE_EARLY_CONFIG' ) && is_string( DFENCE_EARLY_CONFIG ) && '' !== DFENCE_EARLY_CONFIG
		? DFENCE_EARLY_CONFIG
		: ( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR . '/dfence-early.json' : '' );
	if ( '' === $path || ! is_file( $path ) ) {
		return null;
	}
	$raw = @file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- standalone guard, WP not loaded.
	if ( ! is_string( $raw ) || strlen( $raw ) > 65536 ) {
		return null;
	}
	$data = json_decode( $raw, true );
	if ( ! is_array( $data ) ) {
		return null;
	}
	$key = defined( 'DFENCE_EARLY_KEY' ) && is_string( DFENCE_EARLY_KEY ) ? DFENCE_EARLY_KEY : '';
	$sig = isset( $data['signature'] ) && is_string( $data['signature'] ) ? $data['signature'] : '';
	if ( '' !== $key ) {
		if ( '' === $sig ) {
			return null;
		}
		$payload = $data;
		unset( $payload['signature'] );
		$expected = hash_hmac( 'sha256', (string) json_encode( $payload ), $key );
		if ( ! hash_equals( $expected, $sig ) ) {
			return null;
		}
	}
	$expires = isset( $data['expires_at'] ) ? (int) $data['expires_at'] : 0;
	if ( $expires > 0 && $expires < time() ) {
		return null;
	}
	return $data;
}

/** True when $path matches any configured deny prefix. */
function dfence_early_denied( array $config, string $path ): bool {
	$deny = isset( $config['deny_prefixes'] ) && is_array( $config['deny_prefixes'] ) ? $config['deny_prefixes'] : [];
	foreach ( $deny as $prefix ) {
		if ( is_string( $prefix ) && '' !== $prefix && str_starts_with( $path, $prefix ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Best-effort file-based rate check (hashed key, sliding window via
 * file mtime+count). Returns the retry-after seconds when limited.
 */
function dfence_early_rate_limited( array $config, string $path, string $ip ): int {
	$profiles = isset( $config['rate'] ) && is_array( $config['rate'] ) ? $config['rate'] : [];
	foreach ( $profiles as $profile ) {
		if ( ! is_array( $profile ) ) {
			continue;
		}
		$prefix   = isset( $profile['prefix'] ) && is_string( $profile['prefix'] ) ? $profile['prefix'] : '';
		$capacity = isset( $profile['capacity'] ) ? (int) $profile['capacity'] : 0;
		$window   = isset( $profile['window'] ) ? max( 10, (int) $profile['window'] ) : 60;
		if ( '' === $prefix || $capacity < 1 || ! str_starts_with( $path, $prefix ) ) {
			continue;
		}
		// Namespace rate state per blog so subsites never share buckets.
		$blogScope = isset( $config['_blog_key'] ) && is_string( $config['_blog_key'] ) ? $config['_blog_key'] : 'net';
		$file = rtrim( sys_get_temp_dir(), DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR
			. 'dfence_early_' . substr( hash( 'sha256', $blogScope . '|' . $prefix . '|' . $ip ), 0, 40 ) . '.json';
		$count = 0;
		$since = 0;
		if ( is_file( $file ) ) {
			$raw = @file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- standalone guard.
			$decoded = is_string( $raw ) ? json_decode( $raw, true ) : null;
			if ( is_array( $decoded ) ) {
				$count = (int) ( $decoded['count'] ?? 0 );
				$since = (int) ( $decoded['since'] ?? 0 );
				if ( $since > 0 && ( time() - $since ) > $window ) {
					$count = 0;
					$since = 0;
				}
			}
		}
		if ( $since === 0 ) {
			$since = time();
			$count  = 0;
		}
		if ( $count >= $capacity ) {
			return max( 1, $window - ( time() - $since ) );
		}
		$count++;
		@file_put_contents( $file, (string) json_encode( [ 'count' => $count, 'since' => $since ] ), LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- standalone guard.
		return 0;
	}
	return 0;
}

/**
 * Resolve the effective config for this request (M13, v2 snapshots).
 *
 * v2 format: top-level deny_prefixes/rate apply network-wide; the
 * optional `blogs` map keyed by blog ID adds per-blog deny/rate
 * entries (union — a blog entry can only add restrictions, never
 * subtract network ones). Blog ID resolution without WP: for
 * subdirectory multisite the first path segment is matched against
 * the configured blog paths (`blogs` keys may be paths like
 * "/alpha" or numeric IDs when DFENCE_EARLY_BLOG_ID is defined
 * in wp-config). Legacy v1 snapshots (no `blogs`) apply as before.
 *
 * @param array<string, mixed> $config
 * @return array<string, mixed>
 */
function dfence_early_resolve( array $config, string $path ): array {
	$blogs = isset( $config['blogs'] ) && is_array( $config['blogs'] ) ? $config['blogs'] : [];
	if ( [] === $blogs ) {
		return $config;
	}
	$blogKey = null;
	if ( defined( 'DFENCE_EARLY_BLOG_ID' ) ) {
		$blogKey = (string) DFENCE_EARLY_BLOG_ID;
	}
	if ( null === $blogKey || ! isset( $blogs[ $blogKey ] ) ) {
		// Subdirectory multisite: first path segment selects the blog.
		$segments = explode( '/', trim( $path, '/' ) );
		$first    = (string) ( $segments[0] ?? '' );
		if ( '' !== $first && isset( $blogs[ '/' . $first ] ) ) {
			$blogKey = '/' . $first;
		} elseif ( '' !== $first && isset( $blogs[ $first ] ) ) {
			$blogKey = $first;
		}
	}
	if ( null === $blogKey || ! isset( $blogs[ $blogKey ] ) || ! is_array( $blogs[ $blogKey ] ) ) {
		return $config;
	}
	$blog = $blogs[ $blogKey ];
	$out  = $config;
	$deny = isset( $config['deny_prefixes'] ) && is_array( $config['deny_prefixes'] ) ? $config['deny_prefixes'] : [];
	if ( isset( $blog['deny_prefixes'] ) && is_array( $blog['deny_prefixes'] ) ) {
		$deny = array_values( array_unique( array_merge( $deny, $blog['deny_prefixes'] ) ) );
	}
	$rate = isset( $config['rate'] ) && is_array( $config['rate'] ) ? $config['rate'] : [];
	if ( isset( $blog['rate'] ) && is_array( $blog['rate'] ) ) {
		$rate = array_merge( $rate, $blog['rate'] );
	}
	$out['deny_prefixes'] = $deny;
	$out['rate']          = $rate;
	$out['_blog_key']      = $blogKey;
	return $out;
}

/**
 * Apply the early guard for the current request. Invoked automatically
 * at the bottom of this file when required before WordPress loads (the
 * documented wp-config install). Does nothing when no valid snapshot
 * exists. On multisite, v2 snapshots apply network-wide entries plus
 * the current subsite's entries (M13); v1 snapshots remain one global
 * guard for every subsite.
 */
function dfence_early_apply(): void {
	$config = dfence_early_load();
	if ( null === $config ) {
		return;
	}
	$uri  = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '/'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- pre-WP guard: value split by parse_url below, only prefix-compared.
	$path = (string) parse_url( $uri, PHP_URL_PATH ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- pre-WP guard: wp_parse_url() is not loaded yet; path extraction only.
	$config = dfence_early_resolve( $config, $path );
	// Lockout safeguard mirrors the plugin: never guard wp-admin.
	if ( str_starts_with( $path, '/wp-admin/' ) || str_contains( $path, 'admin-ajax.php' ) ) {
		return;
	}
	if ( dfence_early_denied( $config, $path ) ) {
		http_response_code( 403 );
		header( 'Content-Type: text/plain; charset=UTF-8' );
		header( 'Cache-Control: no-store' );
		echo "Blocked.\n";
		exit;
	}
	$ip = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? $_SERVER['REMOTE_ADDR'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- pre-WP guard: hashed into a temp filename key, never output.
	$retry = dfence_early_rate_limited( $config, $path, $ip );
	if ( $retry > 0 ) {
		http_response_code( 429 );
		header( 'Retry-After: ' . $retry );
		header( 'Cache-Control: no-store' );
		echo "Too many requests.\n";
		exit;
	}
}

// Auto-invoke on require (M12 fix — this file previously defined the
// guard but never called it, so the documented wp-config install did
// nothing). Only when the operator opted in by defining
// DFENCE_EARLY_CONFIG, never under CLI, and fail-open on any error.
if ( defined( 'DFENCE_EARLY_CONFIG' ) && 'cli' !== PHP_SAPI ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions -- SAPI check, not a dev function.
	try {
		dfence_early_apply();
	} catch ( \Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch -- fail-open guard by design.
		unset( $e );
	}
}
