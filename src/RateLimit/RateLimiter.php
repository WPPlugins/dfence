<?php
/**
 * Rate-limit evaluation (RATE-LIMITING.md §5–§9).
 * Returns a structured result; NEVER emits responses and never
 * terminates requests — PolicyEngine converts an exceeded result
 * into a Decision, ResponseEmitter (M4) renders it.
 *
 * Backend failure policy is per-profile: fail-open (default) allows
 * the request and records a storage_error signal; fail-closed is
 * only for explicitly configured critical endpoints. Global
 * fail-closed is forbidden (SECURITY.md §7).
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

use Dfence\Http\RequestContext;
use Dfence\Support\Clock;

final class RateLimitResult {

	public function __construct(
		public readonly bool $limited,
		public readonly bool $allowed,
		public readonly ?EndpointProfile $profile,
		public readonly int $retryAfterSeconds = 0,
		public readonly ?string $storageError = null,
		/** Tokens left in the bucket after this consume (Pro field input). */
		public readonly float $tokensRemaining = 0.0,
		/** Effective bucket capacity for the resolved profile (0 = no profile). */
		public readonly int $capacity = 0,
		/** Adaptive-threshold explanation trail (empty when not applicable). */
		public readonly array $adaptive = [],
	) {}

	/** Usage ratio 0..1 for the resolve profile (0 when none). */
	public function usedRatio(): float {
		if ( $this->capacity <= 0 || null === $this->profile ) {
			return 0.0;
		}
		return max( 0.0, min( 1.0, 1.0 - ( $this->tokensRemaining / (float) $this->capacity ) ) );
	}
}

final class RateLimiter {

	public function __construct(
		private readonly StorageInterface $storage,
		private readonly EndpointProfileResolver $profiles,
		private readonly BucketKeyFactory $keys,
		private readonly Clock $clock,
		private readonly ?AdaptiveThresholds $adaptive = null,
	) {}

	/**
	 * @param bool $verified Request carries a valid challenge cookie
	 *                       (verified clients are never tightened).
	 */
	public function check( RequestContext $request, bool $verified = false ): RateLimitResult {
		$profile = $this->profiles->resolve( $request->path );
		if ( null === $profile ) {
			return new RateLimitResult( false, true, null );
		}

		$now    = $this->clock->now();
		$adjust = $this->adaptive?->adjust( $profile, $verified, $now )
			?? [ 'capacity' => $profile->capacity, 'trail' => [] ];
		$capacity = max( 1, (int) $adjust['capacity'] );
		$trail    = is_array( $adjust['trail'] ?? null ) ? $adjust['trail'] : [];

		$key = $this->keys->keyFor( $profile, $request );
		try {
			$result = $this->storage->consume(
				$key,
				$capacity,
				$profile->refillPerSecond,
				$now,
				$profile->ttlSeconds
			);
		} catch ( \Throwable $e ) {
			if ( $profile->failOpen ) {
				return new RateLimitResult( false, true, $profile, 0, $e->getMessage(), 0.0, $capacity, $trail );
			}
			return new RateLimitResult( true, false, $profile, 60, $e->getMessage(), 0.0, $capacity, $trail );
		}

		$limited = ! $result->allowed;
		$this->adaptive?->recordOutcome( $profile, $limited, $now );

		if ( ! $limited ) {
			return new RateLimitResult( false, true, $profile, 0, null, $result->tokensRemaining, $capacity, $trail );
		}
		return new RateLimitResult(
			true,
			false,
			$profile,
			max( 1, $result->retryAfterSeconds ),
			null,
			$result->tokensRemaining,
			$capacity,
			$trail
		);
	}

	public function storage(): StorageInterface {
		return $this->storage;
	}
}
