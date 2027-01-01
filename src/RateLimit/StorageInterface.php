<?php
/**
 * Atomic bucket storage contract (RATE-LIMITING.md §5).
 * One operation: load state, refill from elapsed time, decide,
 * consume if allowed, persist, refresh expiry — atomically where
 * the backend supports it. Adapters that cannot guarantee atomicity
 * MUST report guarantees() honestly; never label them race-proof.
 *
 * Time unit: seconds (unix). Refill rate: tokens per second (float).
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

interface StorageInterface {

	/**
	 * Atomically consume-1-or-refuse for the given bucket.
	 *
	 * @throws \RuntimeException On backend failure (caller decides
	 *                           fail-open vs fail-closed per profile).
	 */
	public function consume(
		string $bucketKey,
		int $capacity,
		float $refillPerSecond,
		int $now,
		int $ttlSeconds
	): BucketResult;

	/** Short backend identifier for health reporting (e.g. "redis"). */
	public function name(): string;

	/**
	 * Atomicity/persistence guarantees, machine-readable:
	 * ['atomic' => bool, 'persistent' => bool]
	 *
	 * @return array{atomic: bool, persistent: bool}
	 */
	public function guarantees(): array;
}
