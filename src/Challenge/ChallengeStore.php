<?php
/**
 * One-time challenge state (CHALLENGE-SYSTEM §3: prefer server-side
 * state for one-time verification). State carries: attempts left,
 * consumed flag (replay kill), expiry, difficulty, safe return path
 * (server-side only — never trusted from the client).
 *
 * Two implementations: InMemory (tests/dev) and Transient (WP
 * transients in production via Bootstrap factory).
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

interface ChallengeStore {

	/** @param array<string, mixed> $state */
	public function save( string $challengeId, array $state, int $ttlSeconds ): void;

	/** @return array<string, mixed>|null */
	public function load( string $challengeId ): ?array;

	/** @param array<string, mixed> $state */
	public function update( string $challengeId, array $state, int $ttlSeconds ): void;

	public function delete( string $challengeId ): void;
}
