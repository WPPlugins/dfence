<?php
/**
 * Process-local storage. Atomic per-process only; NOT persistent.
 * Used in tests and as last-resort fallback — never marketed as
 * cross-worker protection (RATE-LIMITING.md §4/§5 honesty).
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class InMemoryStorage implements StorageInterface {

	/** @var array<string, array{tokens: float, updated_at: int, expires_at: int}> */
	private array $buckets = [];

	/** @var int[] */
	private array $order = [];

	public function __construct(
		private readonly int $maxBuckets = 10000,
	) {}

	public function consume( string $bucketKey, int $capacity, float $refillPerSecond, int $now, int $ttlSeconds ): BucketResult {
		$existing = $this->buckets[ $bucketKey ] ?? null;
		if ( null !== $existing && $existing['expires_at'] < $now ) {
			unset( $this->buckets[ $bucketKey ] );
			$existing = null;
		}
		$state = null !== $existing
			? [ 'tokens' => $existing['tokens'], 'updated_at' => $existing['updated_at'] ]
			: TokenBucket::initial( $capacity, $now );

		[ $newState, $result ] = TokenBucket::consume( $state, $capacity, $refillPerSecond, $now );
		$this->put( $bucketKey, $newState, $now + max( 60, $ttlSeconds ) );
		return $result;
	}

	/** @param array{tokens: float, updated_at: int} $state */
	private function put( string $key, array $state, int $expiresAt ): void {
		if ( ! isset( $this->buckets[ $key ] ) ) {
			if ( count( $this->buckets ) >= $this->maxBuckets ) {
				$oldest = array_shift( $this->order );
				if ( is_string( $oldest ) ) {
					unset( $this->buckets[ $oldest ] );
				}
			}
			$this->order[] = $key;
		}
		$this->buckets[ $key ] = [
			'tokens'     => $state['tokens'],
			'updated_at' => $state['updated_at'],
			'expires_at' => $expiresAt,
		];
	}

	public function name(): string {
		return 'memory';
	}

	public function guarantees(): array {
		return [ 'atomic' => true, 'persistent' => false ];
	}

	public function count(): int {
		return count( $this->buckets );
	}

	/** Remove expired buckets (M4 cleanup parity with DatabaseStorage). */
	public function pruneExpired( int $now ): int {
		$removed = 0;
		foreach ( $this->buckets as $key => $bucket ) {
			if ( $bucket['expires_at'] < $now ) {
				unset( $this->buckets[ $key ] );
				$removed++;
			}
		}
		if ( $removed > 0 ) {
			$this->order = array_values( array_filter( $this->order, fn ( $k ): bool => isset( $this->buckets[ $k ] ) ) );
		}
		return $removed;
	}
}
