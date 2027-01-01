<?php
/**
 * Database fallback storage (DATABASE.md dfence_rate_buckets).
 *
 * HONEST LIMITATIONS (RATE-LIMITING.md §5): read-modify-write via
 * SELECT then INSERT ... ON DUPLICATE KEY UPDATE is NOT atomic under
 * concurrency. Concurrent workers can both read the same state and
 * both consume. Documented, tested where feasible, and reported
 * here via guarantees() — never marketed as race-proof. Prefer the
 * Redis adapter whenever available.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

class DatabaseStorage implements StorageInterface {

	public function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dfence_rate_buckets';
	}

	public function consume( string $bucketKey, int $capacity, float $refillPerSecond, int $now, int $ttlSeconds ): BucketResult {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			throw new \RuntimeException( 'DatabaseStorage: $wpdb unavailable.' );
		}

		// phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from injected clock via caller time; SQL uses NOW from PHP gmdate bound param below.
		$nowStr = gmdate( 'Y-m-d H:i:s', $now );

		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare( 'SELECT state_json FROM %i WHERE bucket_hash = %s', $this->table(), $bucketKey )
		);

		$state = TokenBucket::initial( $capacity, $now );
		if ( is_object( $row ) && isset( $row->state_json ) && is_string( $row->state_json ) ) {
			$decoded = json_decode( $row->state_json, true );
			if ( is_array( $decoded ) && isset( $decoded['tokens'], $decoded['updated_at'] ) ) {
				$state = [
					'tokens'     => (float) $decoded['tokens'],
					'updated_at' => (int) $decoded['updated_at'],
				];
			}
		}

		[ $newState, $result ] = TokenBucket::consume( $state, $capacity, $refillPerSecond, $now );

		$expiresAt = gmdate( 'Y-m-d H:i:s', $now + max( 60, $ttlSeconds ) ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- as above.
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'INSERT INTO %i (bucket_hash, state_json, expires_at, updated_at) VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE state_json = VALUES(state_json), expires_at = VALUES(expires_at), updated_at = VALUES(updated_at)',
				$this->table(),
				$bucketKey,
				(string) json_encode( $newState ),
				$expiresAt,
				$nowStr
			)
		);
		return $result;
	}

	/**
	 * Batched expiry purge (M4 cron). Deletes at most $batchSize rows
	 * per call so cleanup never locks large tables (DATABASE.md §6).
	 *
	 * @return int Rows deleted.
	 */
	public function pruneExpired( int $now, int $batchSize = 500 ): int {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return 0;
		}
		$batchSize = max( 1, min( 5000, $batchSize ) );
		$nowStr    = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from injected/caller time.
		$deleted   = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'DELETE FROM %i WHERE expires_at < %s LIMIT %d',
				$this->table(),
				$nowStr,
				$batchSize
			)
		);
		return is_int( $deleted ) ? $deleted : 0;
	}

	public function name(): string {
		return 'database';
	}

	public function guarantees(): array {
		return [ 'atomic' => false, 'persistent' => true ];
	}
}
