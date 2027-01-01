<?php
/**
 * Rate-limit escalation ladder (FREEMIUM §3.3, Pro):
 * repeated limited requests for the SAME client + profile climb
 * 429 → browser challenge → bounded temporary restriction.
 *
 * Safety rails (governing principle: never punish the plausible):
 *  - Free edition: disabled — always a plain 429 (zero writes).
 *  - Verified browsers: never escalate; their strikes are cleared
 *    because they already paid the challenge cost.
 *  - Admin/admin-ajax/allowlisted clients never reach this code
 *    (rate limiting itself is skipped/decided elsewhere).
 *  - Counter keys are hashed bucket keys; no raw IP is stored.
 *  - A counter-store failure means "no escalation" — the client
 *    gets the ordinary 429, never an invented restriction.
 *  - The restriction TTL equals the ladder window and is written by
 *    the pipeline (PolicyEngine stays free of side effects).
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

use Dfence\Http\RequestContext;
use Dfence\Licensing\EntitlementService;
use Dfence\Support\Clock;

final class EscalationLadder {

	/** @var array{challenge_at: int, restrict_at: int, window_seconds: int} */
	private array $config;

	public function __construct(
		private readonly EntitlementService $entitlements,
		private readonly EscalationStoreInterface $store,
		private readonly BucketKeyFactory $keys,
		private readonly Clock $clock,
		array $config = [],
	) {
		$this->config = [
			'challenge_at'   => max( 2, (int) ( $config['challenge_at'] ?? 3 ) ),
			'restrict_at'    => max( 3, (int) ( $config['restrict_at'] ?? 6 ) ),
			'window_seconds' => max( 60, (int) ( $config['window_seconds'] ?? 600 ) ),
		];
		if ( $this->config['restrict_at'] <= $this->config['challenge_at'] ) {
			$this->config['restrict_at'] = $this->config['challenge_at'] + 1;
		}
	}

	public function enabled(): bool {
		return $this->entitlements->can( 'ratelimit.escalation_ladder' );
	}

	/**
	 * Decide the escalation step for a request that just hit its limit.
	 *
	 * @return array{action: string, trail: array<string, mixed>}
	 *         action: rate_limit | challenge | temporary_restrict
	 */
	public function evaluate( RequestContext $request, EndpointProfile $profile, bool $verified ): array {
		$trail = [
			'window'       => $this->config['window_seconds'],
			'challenge_at' => $this->config['challenge_at'],
			'restrict_at'  => $this->config['restrict_at'],
			'backend'      => $this->store->name(),
		];

		if ( ! $this->enabled() ) {
			return [ 'action' => 'rate_limit', 'trail' => $trail + [ 'state' => 'disabled' ] ];
		}

		$key = $this->keys->keyFor( $profile, $request );

		if ( $verified ) {
			// Verified visitors already proved themselves; clearing the
			// strikes keeps the ladder from punishing them later.
			try {
				$this->store->clear( $key );
			} catch ( \Throwable ) {
				// Best effort only.
			}
			return [ 'action' => 'rate_limit', 'trail' => $trail + [ 'state' => 'verified_grace' ] ];
		}

		try {
			$strike = $this->store->increment( $key, $this->config['window_seconds'], $this->clock->now() );
		} catch ( \Throwable ) {
			return [ 'action' => 'rate_limit', 'trail' => $trail + [ 'state' => 'store_error' ] ];
		}

		$trail['strike'] = $strike;
		if ( $strike >= $this->config['restrict_at'] ) {
			return [ 'action' => 'temporary_restrict', 'trail' => $trail + [ 'state' => 'restricted' ] ];
		}
		if ( $strike >= $this->config['challenge_at'] ) {
			return [ 'action' => 'challenge', 'trail' => $trail + [ 'state' => 'challenged' ] ];
		}
		return [ 'action' => 'rate_limit', 'trail' => $trail + [ 'state' => 'limited' ] ];
	}
}
