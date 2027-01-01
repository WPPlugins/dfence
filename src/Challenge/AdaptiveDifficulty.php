<?php
/**
 * Adaptive challenge difficulty (FREEMIUM §3.4, Pro:
 * `challenge.adaptive_difficulty`).
 *
 * The challenge under attack should cost more to solve, without
 * punishing plausible visitors:
 *  - Free edition: disabled — difficulty is exactly the configured
 *    profile value.
 *  - Pro: after measured pressure (enough challenges issued in the
 *    window), difficulty rises by a bounded step (+4, ×2 hardest),
 *    never above the profile value and never above the hard ceiling.
 *  - Verified browsers never see a challenge (they skip it in the
 *    engine), so they are structurally unaffected.
 *  - Every adjustment returns an explainable trail; a store failure
 *    means "no pressure" (profile difficulty), never a fabricated bump.
 *  - Issued challenges stay valid: verification uses the difficulty
 *    stored with the challenge.
 *
 * Reuses the escalation counter store interface (hashed keys).
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

use Dfence\Licensing\EntitlementService;
use Dfence\RateLimit\EscalationStoreInterface;
use Dfence\Support\Clock;

final class AdaptiveDifficulty {

	public const HARD_CEILING   = 20;
	public const BUMP_BITS      = 4;

	/** @var array{challenge_threshold: int, window_seconds: int} */
	private array $config;

	public function __construct(
		private readonly EntitlementService $entitlements,
		private readonly EscalationStoreInterface $store,
		private readonly Clock $clock,
		array $config = [],
	) {
		$this->config = [
			'challenge_threshold' => max( 1, (int) ( $config['challenge_threshold'] ?? 10 ) ),
			'window_seconds'      => max( 60, (int) ( $config['window_seconds'] ?? 300 ) ),
		];
	}

	public function enabled(): bool {
		return $this->entitlements->can( 'challenge.adaptive_difficulty' );
	}

	/**
	 * Record one issued challenge under $scope.
	 *
	 * @return array{challenge: array<string, mixed>, trail: array<string, mixed>}
	 *         The (possibly bumped) profile to issue with, plus the trail.
	 */
	public function observe( string $scope, array $profile, int $profileDifficulty ): array {
		$trail = [
			'profile_difficulty' => $profileDifficulty,
			'backend'            => $this->store->name(),
			'window'             => $this->config['window_seconds'],
		];
		if ( ! $this->enabled() ) {
			return [ 'challenge' => $profile, 'trail' => $trail + [ 'state' => 'disabled' ] ];
		}

		try {
			$count = $this->store->increment( 'challenge:' . $scope, $this->config['window_seconds'], $this->clock->now() );
		} catch ( \Throwable ) {
			return [ 'challenge' => $profile, 'trail' => $trail + [ 'state' => 'store_error' ] ];
		}
		$trail['issued'] = $count;

		if ( $count >= $this->config['challenge_threshold'] ) {
			$bumped = min( self::HARD_CEILING, $profileDifficulty + self::BUMP_BITS );
			if ( $bumped > $profileDifficulty ) {
				$profile['difficulty_bits'] = $bumped;
				return [
					'challenge' => $profile,
					'trail'     => $trail + [ 'state' => 'tightened', 'difficulty' => $bumped ],
				];
			}
			return [ 'challenge' => $profile, 'trail' => $trail + [ 'state' => 'capped', 'difficulty' => $bumped ] ];
		}

		return [ 'challenge' => $profile, 'trail' => $trail + [ 'state' => 'baseline' ] ];
	}

	public function storeName(): string {
		return $this->store->name();
	}
}
