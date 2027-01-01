<?php
/**
 * Baseline counter seam for adaptive rate limiting (FREEMIUM §3.3,
 * `ratelimit.adaptive`). Only LIMITED (429) outcomes are recorded —
 * a calm site performs zero writes, and the counters hold no
 * identifiers. Implementations must be bounded and fail-safe.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

interface BaselineStoreInterface {

	/** Record one limited outcome for $profileName at $now. */
	public function recordLimited( string $profileName, int $now ): void;

	/** Limited outcomes inside the sliding window ending at $now. */
	public function limitedCount( string $profileName, int $now ): int;

	/** Backend identifier for diagnostics ("in-memory", "transient"). */
	public function name(): string;
}
