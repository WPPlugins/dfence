<?php
/**
 * Storage selection with capability probing (RATE-LIMITING.md §4).
 * Order: Redis (atomic, persistent) -> object cache (ONLY with an
 * external persistent cache drop-in — core's per-request array cache
 * is not usable because buckets must survive requests) -> database
 * fallback (persistent, non-atomic, documented) -> in-memory (last
 * resort, per-process only). Never assumes Redis semantics from
 * wp_cache_* existence.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class StorageFactory {

	/**
	 * @param array{redis?: array{host?: string, port?: int, timeout?: float}|null, prefer_database?: bool} $options
	 */
	public static function create( array $options = [] ): StorageInterface {
		if ( ! ( $options['prefer_database'] ?? false ) && RedisStorage::available() ) {
			try {
				return RedisStorage::connect( $options['redis'] ?? [] );
			} catch ( \Throwable ) {
				// Fall through: Redis probed unavailable/unreachable.
			}
		}

		// Object cache is usable ONLY when an external persistent
		// cache is in use. Core's per-request array cache looks like
		// an object cache (wp_cache_* exist) but loses state between
		// requests — selecting it made every bucket reset, so rate
		// limiting silently never triggered on a stock WordPress
		// (found in M11 live smoke). Fall through to the database.
		if (
			function_exists( 'wp_using_ext_object_cache' )
			&& wp_using_ext_object_cache()
			&& function_exists( 'wp_cache_get' )
			&& function_exists( 'wp_cache_add' )
		) {
			return new ObjectCacheStorage();
		}

		if ( isset( $GLOBALS['wpdb'] ) && $GLOBALS['wpdb'] instanceof \wpdb ) {
			return new DatabaseStorage();
		}

		return new InMemoryStorage();
	}
}
