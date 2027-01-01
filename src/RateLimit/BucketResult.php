<?php
/**
 * Outcome of one atomic bucket operation.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class BucketResult {

	public function __construct(
		public readonly bool $allowed,
		public readonly float $tokensRemaining,
		public readonly int $retryAfterSeconds,
	) {}

	public static function fromState( float $tokens, float $refillPerSecond, bool $allowed ): self {
		$retry = 0;
		if ( ! $allowed && $refillPerSecond > 0 ) {
			$retry = (int) ceil( ( 1.0 - $tokens ) / $refillPerSecond );
		}
		return new self( $allowed, max( 0.0, $tokens ), max( 0, $retry ) );
	}
}
