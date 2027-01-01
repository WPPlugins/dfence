<?php
/**
 * In-memory baseline counters (tests + transient-less environments).
 * Bounded: per-profile minute buckets, pruned on read. Process-local,
 * so production prefers TransientBaselineStore.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class InMemoryBaselineStore implements BaselineStoreInterface {

	/** @var array<string, array<int, int>> profile => bucket index => count */
	private array $buckets = [];

	public function __construct(
		private readonly int $windowSeconds = 300,
		private readonly int $bucketSeconds = 60,
	) {}

	public function recordLimited( string $profileName, int $now ): void {
		$bucket = intdiv( $now, $this->bucketSeconds );
		$key    = substr( $profileName, 0, 32 );
		$this->buckets[ $key ][ $bucket ] = ( $this->buckets[ $key ][ $bucket ] ?? 0 ) + 1;
		$this->prune( $now );
	}

	public function limitedCount( string $profileName, int $now ): int {
		$this->prune( $now );
		$key = substr( $profileName, 0, 32 );
		return array_sum( $this->buckets[ $key ] ?? [] );
	}

	public function name(): string {
		return 'in-memory';
	}

	private function prune( int $now ): void {
		$oldest = intdiv( $now - $this->windowSeconds, $this->bucketSeconds );
		foreach ( $this->buckets as $key => $buckets ) {
			foreach ( array_keys( $buckets ) as $bucket ) {
				if ( $bucket < $oldest ) {
					unset( $this->buckets[ $key ][ $bucket ] );
				}
			}
		}
	}
}
