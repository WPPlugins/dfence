<?php
/**
 * Pure token-bucket math (RATE-LIMITING.md §2), shared by every adapter
 * so behavior is identical across backends; only atomicity differs.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class TokenBucket {

	/** @param array{tokens: float, updated_at: int} $state */
	public static function refill( array $state, int $capacity, float $refillPerSecond, int $now ): float {
		$elapsed = max( 0, $now - (int) ( $state['updated_at'] ?? $now ) );
		$tokens  = (float) ( $state['tokens'] ?? $capacity );
		$refs    = min( (float) $capacity, $tokens + ( $elapsed * $refillPerSecond ) );
		return max( 0.0, $refs );
	}

	/**
	 * @param array{tokens: float, updated_at: int} $state
	 * @return array{0: array{tokens: float, updated_at: int}, 1: BucketResult}
	 */
	public static function consume( array $state, int $capacity, float $refillPerSecond, int $now ): array {
		$tokens  = self::refill( $state, $capacity, $refillPerSecond, $now );
		$allowed = $tokens >= 1.0;
		if ( $allowed ) {
			$tokens -= 1.0;
		}
		return [
			[ 'tokens' => $tokens, 'updated_at' => $now ],
			BucketResult::fromState( $tokens, $refillPerSecond, $allowed ),
		];
	}

	/** @return array{tokens: float, updated_at: int} */
	public static function initial( int $capacity, int $now ): array {
		return [ 'tokens' => (float) $capacity, 'updated_at' => $now ];
	}
}
