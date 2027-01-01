<?php
/**
 * Adaptive rate-limit baselines (FREEMIUM §3.3, Pro).
 *
 * Governing principle: never punish the plausible. Therefore the
 * adaptation is one-directional and conservative:
 *
 *  - Free edition: feature disabled — thresholds are exactly the
 *    configured profile values (zero writes, zero behavior change).
 *  - Verified browsers (valid challenge cookie): never tightened.
 *    A visitor who already paid the automation cost keeps the
 *    baseline even while an attack is running.
 *  - Unverified clients: tightened (×0.75 by default) only after the
 *    profile shows measurable pressure — enough limited outcomes in
 *    the sliding window. Measured pressure, never a guess.
 *  - Capacity never rises above the configured baseline.
 *  - Every adjustment carries a trail for the decision log; a
 *    store failure yields "no pressure" (baseline), never a
 *    fabricated crackdown.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

use Dfence\Licensing\EntitlementService;

final class AdaptiveThresholds {

	/** @var array{tighten_factor: float, threshold_floor: int, window_seconds: int} */
	private array $config;

	public function __construct(
		private readonly EntitlementService $entitlements,
		private readonly BaselineStoreInterface $store,
		array $config = [],
	) {
		$tighten = (float) ( $config['tighten_factor'] ?? 0.75 );
		$floor   = (int) ( $config['threshold_floor'] ?? 10 );
		$this->config = [
			'tighten_factor'  => max( 0.25, min( 0.9, $tighten ) ),
			'threshold_floor' => max( 1, $floor ),
			'window_seconds'  => 300,
		];
	}

	/** Whether the edition unlocks adaptive thresholds. */
	public function enabled(): bool {
		return $this->entitlements->can( 'ratelimit.adaptive' );
	}

	/**
	 * Effective capacity for this request + explanation trail.
	 *
	 * @return array{capacity: int, trail: array<string, mixed>}
	 */
	public function adjust( EndpointProfile $profile, bool $verified, int $now ): array {
		$base = max( 1, $profile->capacity );
		if ( ! $this->enabled() ) {
			return [
				'capacity' => $base,
				'trail'    => [ 'state' => 'disabled', 'base' => $base ],
			];
		}

		$limited = 0;
		try {
			$limited = $this->store->limitedCount( $profile->name, $now );
		} catch ( \Throwable ) {
			// A broken counter store must never tighten by accident.
			$limited = 0;
		}
		$threshold = max( $this->config['threshold_floor'], (int) ceil( $base / 2 ) );
		$trail     = [
			'base'      => $base,
			'limited'   => $limited,
			'threshold' => $threshold,
			'backend'   => $this->store->name(),
		];

		if ( $verified ) {
			return [
				'capacity' => $base,
				'trail'    => $trail + [ 'state' => 'verified_baseline' ],
			];
		}

		if ( $limited >= $threshold ) {
			$tightened = max( 1, (int) ceil( $base * $this->config['tighten_factor'] ) );
			return [
				'capacity' => $tightened,
				'trail'    => $trail + [ 'state' => 'tightened', 'capacity' => $tightened ],
			];
		}

		return [
			'capacity' => $base,
			'trail'    => $trail + [ 'state' => 'baseline' ],
		];
	}

	/** Record the outcome of this check (only limited outcomes are stored). */
	public function recordOutcome( EndpointProfile $profile, bool $limited, int $now ): void {
		if ( ! $limited || ! $this->enabled() ) {
			return;
		}
		try {
			$this->store->recordLimited( $profile->name, $now );
		} catch ( \Throwable ) {
			// Observation is best-effort; never fatal a request.
		}
	}

	public function storeName(): string {
		return $this->store->name();
	}
}
