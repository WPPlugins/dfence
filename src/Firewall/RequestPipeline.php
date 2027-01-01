<?php
/**
 * Request pipeline: context -> policy decision -> redacted event (M2).
 * Still observational-only in monitor mode (the install default):
 * decisions are computed and logged with full trace, nothing is
 * enforced, nothing terminates. Enforcement emission arrives in M4
 * behind ResponseEmitter; detectors never emit responses (§4).
 *
 * @package Dfence\Firewall
 */

declare(strict_types=1);

namespace Dfence\Firewall;

use Dfence\Detection\DetectorRunner;
use Dfence\Http\RequestContext;
use Dfence\Http\ResponseEmitter;
use Dfence\Logging\EventLogger;
use Dfence\Logging\RestrictionRepository;
use Dfence\Rules\RuleRepository;

final class RequestPipeline {

	public function __construct(
		private readonly EventLogger $logger,
		private readonly ?PolicyEngine $policy = null,
		private readonly ?RuleRepository $rules = null,
		private readonly ?ResponseEmitter $emitter = null,
		private readonly ?DetectorRunner $detectors = null,
		private readonly ?RiskScorer $scorer = null,
		private readonly ?RestrictionRepository $restrictions = null,
		private readonly int $restrictTtlSeconds = 3600,
	) {}

	public function observe( RequestContext $request ): void {
		$start = hrtime( true );
		try {
			if ( null !== $this->policy ) {
				$stored   = null !== $this->rules ? $this->rules->enabledRules() : [];
				$signals  = [];
				$risk     = 0;
				if ( null !== $this->detectors ) {
					$detection = $this->detectors->run( $request );
					$signals   = $detection->toSignalMap();
					if ( null !== $this->scorer ) {
						$risk = $this->scorer->score( $signals )['score'];
					}
				}
				$decision = $this->policy->decide( $request, $stored, $signals, $risk );
				$elapsed  = intdiv( hrtime( true ) - $start, 1000 );
				$this->logger->logDecision( $request, $decision, $elapsed );
				// Match stats (M7): derived from live decisions only.
				if ( null !== $this->rules ) {
					foreach ( $decision->matchedRuleIds as $uuid ) {
						try {
							$this->rules->recordMatch( $uuid, time() ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC epoch for stats.
						} catch ( \Throwable ) {
							// Stats must never break a request.
						}
					}
				}
				// A temporary restriction must OUTLIVE the request it
				// fired on (previously it was just a 403 with no row
				// and no duration). Persistence happens here — never in
				// PolicyEngine — so simulation cannot write state.
				if (
					null !== $this->restrictions
					&& ! $decision->dryRun
					&& Decision::TEMPORARY_RESTRICT === $decision->action
					&& '' !== $request->clientIp
				) {
					$ttl = (int) ( $decision->retryAfter ?? $this->restrictTtlSeconds );
					foreach ( $stored as $matchedRule ) {
						if ( in_array( $matchedRule->uuid, $decision->matchedRuleIds, true ) && isset( $matchedRule->meta['restrict_ttl_seconds'] ) ) {
							$ttl = (int) $matchedRule->meta['restrict_ttl_seconds'];
							break;
						}
					}
					$ttl = max( 60, min( 86400, $ttl ) );
					try {
						$now = time();
						$this->restrictions->add( $request->clientIp, 'ip', 'rule_restrict', $now + $ttl, 0, $now );
					} catch ( \Throwable ) {
						// Restriction persistence must never fatal.
					}
				}
				// M4 enforcement tail: logging already happened, so a
				// blocked request still leaves its trace. Monitor mode
				// and admin requests never reach emit (shouldEnforce).
				if ( null !== $this->emitter && $this->emitter->shouldEnforce( $decision, $request ) ) {
					$this->emitter->emit( $decision, $request );
				}
				return;
			}
			$this->logger->logObserved( $request, intdiv( hrtime( true ) - $start, 1000 ) );
		} catch ( \Throwable ) {
			// Observer/emitter must never fatal a request (fail-open,
			// SECURITY §7). The production terminator exits by design.
		}
	}
}
