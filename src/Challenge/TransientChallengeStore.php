<?php
/**
 * WordPress-transient-backed challenge store (production default).
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

final class TransientChallengeStore implements ChallengeStore {

	private const PREFIX = 'dfence_ch_';

	public function save( string $challengeId, array $state, int $ttlSeconds ): void {
		if ( function_exists( 'set_transient' ) ) {
			set_transient( self::PREFIX . $challengeId, $state, max( 30, $ttlSeconds ) );
		}
	}

	public function load( string $challengeId ): ?array {
		if ( ! function_exists( 'get_transient' ) ) {
			return null;
		}
		$value = get_transient( self::PREFIX . $challengeId );
		return is_array( $value ) ? $value : null;
	}

	public function update( string $challengeId, array $state, int $ttlSeconds ): void {
		$this->save( $challengeId, $state, $ttlSeconds );
	}

	public function delete( string $challengeId ): void {
		if ( function_exists( 'delete_transient' ) ) {
			delete_transient( self::PREFIX . $challengeId );
		}
	}
}
