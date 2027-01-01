<?php
/**
 * Centralized entitlement facade (docs/FREEMIUM.md §4.3).
 * The ONLY gate other code touches: detectors/rules/pipeline never
 * call Freemius (or any license check) directly, and never scatter
 * is_pro()-style checks. Pre-M8 ships a real Free implementation;
 * M8 swaps in the Freemius-backed one behind this interface.
 *
 * Fallback ladder (§4.3): live license state -> cached last-known ->
 * Free baseline (core protection always enforces at Free level;
 * premium capabilities degrade off). Implemented in the M8
 * Freemius adapter; the Free implementation here is the floor.
 *
 * @package Dfence\Licensing
 */

declare(strict_types=1);

namespace Dfence\Licensing;

interface EntitlementService {

	/** @return 'free'|'pro' */
	public function edition(): string;

	public function can( string $feature ): bool;

	/**
	 * Numeric ceiling for a limit key, or NULL meaning UNLIMITED.
	 *
	 * NULL is a real answer, not "missing": never write
	 * `limit( $k ) ?? <default>` in consumer code — that would give a
	 * paid edition the Free cap. Use {@see Limits::ceiling()} when a
	 * loop needs a number, and {@see Limits::isUnlimited()} when the
	 * UI must say "unlimited". Keys mirror FREEMIUM.md §3
	 * (e.g. rules.max_count, retention.events_days_max).
	 */
	public function limit( string $key ): ?int;
}
