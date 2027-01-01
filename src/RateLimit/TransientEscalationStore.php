<?php
/**
 * Transient-backed escalation counters (production). Keys are hashed
 * bucket keys; TTL is the ladder window. A transient failure means
 * "no escalation" (stay at 429), never an invented restriction.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class TransientEscalationStore implements EscalationStoreInterface {

	private const PREFIX = 'dfence_esc_';

	public function increment( string $key, int $ttlSeconds, int $now ): int {
		if ( ! function_exists( 'get_transient' ) || ! function_exists( 'set_transient' ) ) {
			return 0;
		}
		$name  = $this->key( $key );
		$count = (int) get_transient( $name );
		$count++;
		set_transient( $name, $count, max( 60, $ttlSeconds ) );
		return $count;
	}

	public function clear( string $key ): void {
		if ( function_exists( 'delete_transient' ) ) {
			delete_transient( $this->key( $key ) );
		}
	}

	public function name(): string {
		return 'transient';
	}

	private function key( string $key ): string {
		return self::PREFIX . md5( substr( $key, 0, 64 ) );
	}
}
