<?php
/**
 * In-memory escalation counters (tests + transient-less environments).
 * Bounded by caller key cardinality (hashed profile+client keys).
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class InMemoryEscalationStore implements EscalationStoreInterface {

	/** @var array<string, array{count: int, expires: int}> */
	private array $state = [];

	public function increment( string $key, int $ttlSeconds, int $now ): int {
		$this->prune( $now );
		$key = substr( $key, 0, 64 );
		if ( ! isset( $this->state[ $key ] ) || $this->state[ $key ]['expires'] <= $now ) {
			$this->state[ $key ] = [ 'count' => 0, 'expires' => $now + $ttlSeconds ];
		}
		$this->state[ $key ]['count']++;
		return $this->state[ $key ]['count'];
	}

	public function clear( string $key ): void {
		unset( $this->state[ substr( $key, 0, 64 ) ] );
	}

	public function name(): string {
		return 'in-memory';
	}

	private function prune( int $now ): void {
		foreach ( $this->state as $key => $entry ) {
			if ( $entry['expires'] <= $now ) {
				unset( $this->state[ $key ] );
			}
		}
	}
}
