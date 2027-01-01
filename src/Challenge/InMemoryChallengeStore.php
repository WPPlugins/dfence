<?php
/**
 * Process-local challenge store (tests/dev). FIFO-bounded cardinality.
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class InMemoryChallengeStore implements ChallengeStore {

	/** @var array<string, array{state: array<string, mixed>, expires_at: int}> */
	private array $items = [];

	public function __construct(
		private readonly int $maxEntries = 5000,
	) {}

	public function save( string $challengeId, array $state, int $ttlSeconds ): void {
		if ( count( $this->items ) >= $this->maxEntries ) {
			$oldest = array_key_first( $this->items );
			if ( null !== $oldest ) {
				unset( $this->items[ $oldest ] );
			}
		}
		$this->items[ $challengeId ] = [
			'state'      => $state,
			'expires_at' => ( $state['created_at'] ?? 0 ) + $ttlSeconds,
		];
	}

	public function load( string $challengeId ): ?array {
		$item = $this->items[ $challengeId ] ?? null;
		if ( null === $item ) {
			return null;
		}
		return $item['state'];
	}

	public function update( string $challengeId, array $state, int $ttlSeconds ): void {
		$this->save( $challengeId, $state, $ttlSeconds );
	}

	public function delete( string $challengeId ): void {
		unset( $this->items[ $challengeId ] );
	}
}
