<?php
/**
 * Explainable policy decision (ARCHITECTURE §4, PRD §5).
 * Carries action, reason, risk, matched rules, signals, policy version,
 * and the full trace. Detectors propose; only the PolicyEngine decides.
 * Response emission stays outside (ResponseEmitter arrives with M4).
 *
 * @package Dfence\Firewall
 */

declare(strict_types=1);

namespace Dfence\Firewall;

final class Decision {

	public const ALLOW            = 'allow';
	public const MONITOR          = 'monitor';
	public const RATE_LIMIT       = 'rate_limit';
	public const CHALLENGE        = 'challenge';
	public const BLOCK            = 'block';
	public const TEMPORARY_RESTRICT = 'temporary_restrict';

	/** Actions that may ever terminate/defer a request (enforcement). */
	public const ENFORCING = [ self::RATE_LIMIT, self::CHALLENGE, self::BLOCK, self::TEMPORARY_RESTRICT ];

	/**
	 * @param string[]              $matchedRuleIds Rule UUIDs that matched, in resolution order.
	 * @param array<string, mixed>  $signals        Signal id => detail (redacted, bounded).
	 * @param array<string, mixed>  $trace          Structured resolution trace for the event log.
	 */
	public function __construct(
		public readonly string $action,
		public readonly string $reasonCode,
		public readonly int $riskScore,
		public readonly array $matchedRuleIds,
		public readonly array $signals,
		public readonly int $policyVersion,
		public readonly bool $dryRun,
		public readonly array $trace = [],
		public readonly ?int $retryAfter = null,
		/** Advanced challenge profile overrides (Pro), already sanitized. */
		public readonly array $challenge = [],
	) {}

	/** Effective action after dry-run/monitor-mode resolution. */
	public function effectiveAction(): string {
		if ( $this->dryRun ) {
			return self::MONITOR;
		}
		return $this->action;
	}

	public function wouldEnforce(): bool {
		return in_array( $this->action, self::ENFORCING, true );
	}
}
