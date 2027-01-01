<?php
/**
 * Transient-backed baseline counters (production): cross-request
 * sliding window of limited outcomes per profile. Writes happen only
 * when a limit was actually hit, so calm traffic costs nothing.
 * Any transient failure degrades to "no pressure" (baseline
 * thresholds), never to stricter limits on guesswork.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class TransientBaselineStore implements BaselineStoreInterface {

	private const PREFIX = 'dfence_bl_';

	public function __construct(
		private readonly int $windowSeconds = 300,
		private readonly int $bucketSeconds = 60,
	) {}

	public function recordLimited( string $profileName, int $now ): void {
		if ( ! function_exists( 'get_transient' ) || ! function_exists( 'set_transient' ) ) {
			return;
		}
		$bucket = intdiv( $now, $this->bucketSeconds );
		$key    = $this->key( $profileName, $bucket );
		$count  = (int) get_transient( $key );
		set_transient( $key, $count + 1, $this->windowSeconds + $this->bucketSeconds );
	}

	public function limitedCount( string $profileName, int $now ): int {
		if ( ! function_exists( 'get_transient' ) ) {
			return 0;
		}
		$first  = intdiv( $now - $this->windowSeconds, $this->bucketSeconds );
		$last   = intdiv( $now, $this->bucketSeconds );
		$total  = 0;
		for ( $bucket = $first; $bucket <= $last; $bucket++ ) {
			$total += (int) get_transient( $this->key( $profileName, $bucket ) );
		}
		return $total;
	}

	public function name(): string {
		return 'transient';
	}

	private function key( string $profileName, int $bucket ): string {
		return self::PREFIX . md5( substr( $profileName, 0, 32 ) . ':' . $bucket );
	}
}
