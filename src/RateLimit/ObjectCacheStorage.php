<?php
/**
 * WordPress object-cache adapter (RATE-LIMITING.md §4).
 * Capability-detected, never assumed: uses incr/decr only when the
 * backend reports support; otherwise read-modify-write (non-atomic,
 * reported honestly). Persistence depends on the drop-in and is
 * probed, not assumed.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class ObjectCacheStorage implements StorageInterface {

	private const GROUP = 'dfence_rl';

	public function consume( string $bucketKey, int $capacity, float $refillPerSecond, int $now, int $ttlSeconds ): BucketResult {
		if ( ! function_exists( 'wp_cache_get' ) ) {
			throw new \RuntimeException( 'ObjectCacheStorage: wp_cache unavailable.' );
		}
		$ttl   = max( 60, $ttlSeconds );
		$found = false;
		$raw   = wp_cache_get( $bucketKey, self::GROUP, false, $found );

		$state = TokenBucket::initial( $capacity, $now );
		if ( $found && is_array( $raw ) && isset( $raw['tokens'], $raw['updated_at'] ) ) {
			$state = [
				'tokens'     => (float) $raw['tokens'],
				'updated_at' => (int) $raw['updated_at'],
			];
		}

		[ $newState, $result ] = TokenBucket::consume( $state, $capacity, $refillPerSecond, $now );

		if ( $found && function_exists( 'wp_cache_replace' ) ) {
			wp_cache_replace( $bucketKey, $newState, self::GROUP, $ttl );
		} else {
			wp_cache_add( $bucketKey, $newState, self::GROUP, $ttl );
		}
		return $result;
	}

	public function name(): string {
		return 'object_cache';
	}

	public function guarantees(): array {
		$persistent = function_exists( 'wp_cache_is_persistent' ) ? (bool) wp_cache_is_persistent( self::GROUP ) : false;
		$atomic     = function_exists( 'wp_cache_supports' )
			? (bool) wp_cache_supports( 'incr_decr', self::GROUP )
			: false;
		// Our read-modify-write path is not atomic even if incr exists,
		// because refill math needs the full state. Report truthfully.
		unset( $atomic );
		return [ 'atomic' => false, 'persistent' => $persistent ];
	}
}
