<?php
/**
 * Per-client escalation counter seam (FREEMIUM §3.3, Pro).
 * Keys are the already-hashed bucket keys (never raw IPs); windows
 * are short-lived and bounded. Implementations must never throw.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

interface EscalationStoreInterface {

	/** Increment and return the strike count for $key (window TTL). */
	public function increment( string $key, int $ttlSeconds, int $now ): int;

	/** Reset strikes for $key (e.g. after a verified challenge). */
	public function clear( string $key ): void;

	/** Backend identifier for diagnostics ("in-memory", "transient"). */
	public function name(): string;
}
