<?php
/**
 * Redacting event logger (PRD FR-10, SECURITY.md).
 * Never logs cookies, auth headers, passwords, tokens, bodies, or
 * query values. Client IP is keyed-hashed by default.
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

use Dfence\Firewall\Decision;
use Dfence\Http\RequestContext;
use Dfence\Support\Clock;

final class EventLogger {

	public function __construct(
		private readonly EventRepository $repository,
		private readonly Clock $clock,
		private readonly string $hashKey = '',
		private readonly bool $storeRawIp = false,
	) {}

	/** Whether raw client IPs are stored (Pro opt-in, off by default). */
	public function storesRawIp(): bool {
		return $this->storeRawIp;
	}

	public function logObserved( RequestContext $request, int $processingUs ): void {
		$now = $this->clock->now();
		// phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC event time via gmdate from injected clock (WP timezone handled at display).
		$eventTime = gmdate( 'Y-m-d H:i:s', $now );

		$this->repository->insert( [
			'request_id'       => $request->requestId,
			'event_time'       => $eventTime,
			'action'           => 'monitor',
			'reason_code'      => 'observed',
			'risk_score'       => 0,
			'method'           => $request->method,
			'request_path'     => substr( $request->path, 0, 512 ),
			'client_key'       => $this->clientKey( $request->clientIp ),
			'source_class'     => $request->sourceClass,
			'user_agent_class' => $request->userAgentClass,
			'rule_ids'         => '',
			'processing_us'    => max( 0, $processingUs ),
			'details_json'     => json_encode( [
				'request_type'  => $request->requestType,
				'param_count'   => array_sum( array_map( 'count', $request->queryParams ) ),
				'param_names'   => array_slice( array_keys( $request->queryParams ), 0, 20 ),
				// Raw client IP is stored ONLY under the Pro opt-in.
				...( $this->storeRawIp && '' !== $request->clientIp ? [ 'client_ip' => $request->clientIp ] : [] ),
				// Values intentionally absent (redaction, FR-10).
			] ),
		] );
	}

	/**
	 * Log a policy Decision with its trace (M2).
	 * Effective action is what enforcement would do (monitor under
	 * dry-run); the proposed action stays in details for simulation
	 * visibility. Trace values are redacted by construction: rule
	 * ids/names, reason codes, and signal ids only — never request
	 * values, headers, or bodies.
	 */
	public function logDecision( RequestContext $request, Decision $decision, int $processingUs ): void {
		$now = $this->clock->now();
		// phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC via injected clock.
		$eventTime = gmdate( 'Y-m-d H:i:s', $now );

		$this->repository->insert( [
			'request_id'       => $request->requestId,
			'event_time'       => $eventTime,
			'action'           => substr( $decision->effectiveAction(), 0, 20 ),
			'reason_code'      => substr( $decision->reasonCode, 0, 64 ),
			'risk_score'       => max( 0, min( 100, $decision->riskScore ) ),
			'method'           => $request->method,
			'request_path'     => substr( $request->path, 0, 512 ),
			'client_key'       => $this->clientKey( $request->clientIp ),
			'source_class'     => $request->sourceClass,
			'user_agent_class' => $request->userAgentClass,
			'rule_ids'         => implode( ',', array_slice( $decision->matchedRuleIds, 0, 20 ) ),
			'processing_us'    => max( 0, $processingUs ),
			'details_json'     => json_encode( [
				'request_type'     => $request->requestType,
				'param_count'      => array_sum( array_map( 'count', $request->queryParams ) ),
				'param_names'      => array_slice( array_keys( $request->queryParams ), 0, 20 ),
				'proposed_action'  => $decision->action,
				'dry_run'          => $decision->dryRun,
				'policy_version'   => $decision->policyVersion,
				'trace'            => $decision->trace,
				'signals'          => $decision->signals,
				// Raw client IP is stored ONLY under the Pro opt-in.
				...( $this->storeRawIp && '' !== $request->clientIp ? [ 'client_ip' => $request->clientIp ] : [] ),
				// Values intentionally absent (redaction, FR-10).
			] ),
		] );
	}

	private function clientKey( string $ip ): string {
		if ( '' === $ip ) {
			return '';
		}
		if ( '' !== $this->hashKey ) {
			return hash_hmac( 'sha256', $ip, $this->hashKey );
		}
		return hash( 'sha256', $ip );
	}
}
