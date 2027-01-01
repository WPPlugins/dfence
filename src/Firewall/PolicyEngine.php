<?php
/**
 * Deterministic policy resolution (RULE-ENGINE §8 precedence).
 *
 * Order: system safety > explicit critical deny > endpoint policy >
 * rate limit > custom rules (priority) > risk threshold > safe default.
 * An allow rule NEVER bypasses critical checks or WP authorization,
 * and never suppresses a higher-precedence deny (M2 simplification of
 * the documented precedence: first decisive match wins, in order).
 *
 * Global monitor mode (settings.mode = monitor) forces dry-run:
 * decisions are computed and logged, never enforced. This is the
 * default on install — legitimate visitors never feel attacked by
 * a fresh install's rules.
 *
 * @package Dfence\Firewall
 */

declare(strict_types=1);

namespace Dfence\Firewall;

use Dfence\Challenge\ChallengeManager;
use Dfence\Challenge\ChallengeProfile;
use Dfence\Core\EmergencyControl;
use Dfence\Detection\DetectionResult;
use Dfence\Http\RequestContext;
use Dfence\Licensing\EntitlementService;
use Dfence\Logging\RestrictionRepository;
use Dfence\RateLimit\EscalationLadder;
use Dfence\RateLimit\RateLimiter;
use Dfence\Rules\RuleMatcher;
use Dfence\Rules\StoredRule;
use Dfence\Support\Clock;

final class PolicyEngine {

	/** @var array{provider: string, method: string}|null Global CAPTCHA fallback (M14). */
	private ?array $globalCaptcha = null;

	/**
	 * Global country lists (Pro, 0.5.0): ISO codes to block / challenge
	 * site-wide. Entitlement is re-checked at decision time; unknown
	 * countries are never gated.
	 *
	 * @param string[] $block
	 * @param string[] $challenge
	 */
	public function setCountryLists( array $block, array $challenge ): void {
		$clean = static function ( array $codes ): array {
			$out = [];
			foreach ( $codes as $code ) {
				$code = strtoupper( trim( (string) $code ) );
				if ( (bool) preg_match( '/^[A-Z]{2}$/', $code ) ) {
					$out[ $code ] = true;
				}
			}
			return array_keys( $out );
		};
		$b = $clean( $block );
		$c = array_values( array_diff( $clean( $challenge ), $b ) );
		$this->countryLists = ( [] === $b && [] === $c ) ? null : [ 'block' => $b, 'challenge' => $c ];
	}

	/**
	 * @param array<string, mixed> $signals
	 * @return array{action: string, reason: string, trace: array<string, mixed>}|null
	 */
	private function countryGate( RequestContext $request, bool $verified, array &$signals ): ?array {
		if ( null === $this->countryLists || '' === $request->countryCode ) {
			return null;
		}
		if ( null !== $this->entitlements && ! $this->entitlements->can( 'geo.countries' ) ) {
			return null;
		}
		if ( self::isEnforcementExemptRequest( $request ) ) {
			return null;
		}
		$code = strtoupper( $request->countryCode );
		$signals['country.code'] = $code;

		if ( in_array( $code, $this->countryLists['block'], true ) ) {
			return [
				'action' => Decision::BLOCK,
				'reason' => 'country_blocked',
				'trace'  => [ 'country' => $code, 'list' => 'block' ],
			];
		}
		if ( in_array( $code, $this->countryLists['challenge'], true ) && ! $verified ) {
			return [
				'action' => Decision::CHALLENGE,
				'reason' => 'country_challenged',
				'trace'  => [ 'country' => $code, 'list' => 'challenge' ],
			];
		}
		return null;
	}

	/** @var array{block: string[], challenge: string[]}|null Global country lists (Pro, 0.5.0). */
	private ?array $countryLists = null;

	public function __construct(
		private readonly RuleMatcher $matcher,
		private readonly bool $globalMonitorMode = true,
		private readonly int $policyVersion = 1,
		private readonly ?RateLimiter $rateLimiter = null,
		private readonly ?EmergencyControl $emergency = null,
		private readonly ?Clock $clock = null,
		private readonly ?ChallengeManager $challenges = null,
		private readonly ?RestrictionRepository $restrictions = null,
		private readonly ?EscalationLadder $ladder = null,
		private readonly ?EntitlementService $entitlements = null,
	) {}

	/**
	 * Global CAPTCHA fallback (M14): when set, challenge rules without
	 * a per-rule provider issue with this provider instead. Entitlement
	 * is re-checked at decision time; the site key must be configured
	 * for the widget to render (enforced by the emitter/page).
	 *
	 * @param array{provider?: string, method?: string} $config
	 */
	public function setGlobalCaptcha( array $config ): void {
		$provider = isset( $config['provider'] ) && is_string( $config['provider'] ) ? $config['provider'] : '';
		if ( '' === $provider ) {
			$this->globalCaptcha = null;
			return;
		}
		$method = isset( $config['method'] ) && is_string( $config['method'] ) && in_array( $config['method'], [ 'instead', 'also_pow' ], true )
			? $config['method']
			: 'instead';
		$this->globalCaptcha = [ 'provider' => $provider, 'method' => $method ];
	}

	/**
	 * Verified-browser signal (PRD §5): a completed challenge is a
	 * positive signal, NOT a blanket allowlist. Verified requests skip
	 * re-challenge proposals only; block/rate rules still apply.
	 */
	public function isVerifiedBrowser( RequestContext $request ): bool {
		if ( null === $this->challenges ) {
			return false;
		}
		return $this->challenges->isVerified(
			$request->verifiedCookie,
			$this->challenges->hostOf( $request )
		);
	}

	/**
	 * Admin lockout safeguard (FR-11): wp-admin and admin-ajax requests
	 * are decided and logged, but enforcement never fires on them in
	 * M4 — a bad rule cannot strand administrators out of wp-admin.
	 * (Login-page brute-force handling is endpoint policy in M6+,
	 * still behind dry-run + recovery.)
	 */
	public static function isEnforcementExemptRequest( RequestContext $request ): bool {
		if ( in_array( $request->requestType, [ 'admin', 'admin_ajax' ], true ) ) {
			return true;
		}
		// Login-page lockout safeguard: an authenticated administrator
		// hitting wp-login (re-auth, logout-and-back) must never be
		// blocked or challenged by a rule aimed at brute force.
		if ( 'login' === $request->requestType && function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) {
			return true;
		}
		return false;
	}

	private function baseDryRun( RequestContext $request ): bool {
		if ( self::isEnforcementExemptRequest( $request ) ) {
			return true;
		}
		if ( null !== $this->emergency && null !== $this->clock ) {
			return ! $this->emergency->enforcementEnabled( $this->clock->now() );
		}
		if ( null !== $this->emergency ) {
			$now = time();
			return ! $this->emergency->enforcementEnabled( $now );
		}
		return $this->globalMonitorMode;
	}

	/** Risk-threshold policy (step 6). Scores propose; they never auto-block in M6. */
	private const RISK_CHALLENGE_AT = 75;

	/**
	 * @param StoredRule[]          $rules        Enabled rules (any order; engine sorts).
	 * @param array<string, mixed>  $signals      Detector signal map (from DetectionResult).
	 * @param int                   $riskScore    Combined risk 0-100 (RiskScorer); 0 = unscored.
	 */
	public function decide( RequestContext $request, array $rules, array $signals = [], int $riskScore = 0 ): Decision {
		$dryRun   = $this->baseDryRun( $request );
		$verified = $this->isVerifiedBrowser( $request );
		// Simulation seam (M14): an explicit verified signal in the
		// sample marks the request verified when no challenge manager
		// is wired (simulation engine). Live requests never set this
		// key — RequestPipeline derives it from the cookie instead.
		if ( ! $verified && ! empty( $signals['behavior.verified_browser'] ) ) {
			$verified = true;
		}
		$trace    = [ 'mode' => $dryRun ? 'monitor' : 'enforcement' ];
		if ( $verified ) {
			$signals['behavior.verified_browser'] = true;
			$trace['verified_browser'] = true;
		}
		if ( self::isEnforcementExemptRequest( $request ) ) {
			$trace['enforcement_exempt'] = $request->requestType;
		}
		if ( null !== $this->emergency ) {
			$now             = $this->clock?->now() ?? time();
			$trace['emergency_mode'] = $this->emergency->mode( $now );
		}

		// Explicit client restrictions (precedence step 1: system
		// safety / explicit deny). Admin requests are exempt (lockout
		// safeguard wins); verified browsers are NOT exempt — an
		// explicit admin restriction outranks a challenge pass.
		$allowlisted = false;
		if ( null !== $this->restrictions && ! self::isEnforcementExemptRequest( $request ) && '' !== $request->clientIp ) {
			$now = $this->clock?->now() ?? time();
			try {
				if ( $this->restrictions->isRestricted( $request->clientIp, $now ) ) {
					$trace['restriction'] = 'client_restricted';
					return new Decision(
						action: Decision::TEMPORARY_RESTRICT,
						reasonCode: 'client_restricted',
						riskScore: $riskScore,
						matchedRuleIds: [],
						signals: $signals,
						policyVersion: $this->policyVersion,
						dryRun: $dryRun,
						trace: $trace,
					);
				}
				// Allow entries skip nuisance controls only (rate
				// limiting + automatic risk challenge). Explicit
				// restrictions, rules, and WP authorization still apply.
				$allowlisted = $this->restrictions->isAllowed( $request->clientIp, $now );
				if ( $allowlisted ) {
					$trace['allowlisted'] = true;
				}
			} catch ( \Throwable ) {
				// Restriction lookup failure must never fatal (fail-open).
			}
		}

		$matchedIds = [];

		$trace['country'] = [ 'code' => '' !== $request->countryCode ? $request->countryCode : 'unknown' ];

		// Global country lists (Pro, 0.5.0): site-wide allow/challenge/
		// block by country, resolved locally from the bundled GeoIP
		// table. Ranked with explicit restrictions — before rate
		// limiting and rules — but never for unknown countries, never
		// for enforcement-exempt (admin) requests, and verified
		// browsers skip the challenge list (they never skip a block).
		$gate = $this->countryGate( $request, $verified, $signals );
		if ( null !== $gate ) {
			$trace['country_gate'] = $gate['trace'];
			return new Decision(
				action: $gate['action'],
				reasonCode: $gate['reason'],
				riskScore: $riskScore,
				matchedRuleIds: [],
				signals: $signals,
				policyVersion: $this->policyVersion,
				dryRun: $dryRun,
				trace: $trace,
			);
		}

		// Rate limiting (precedence per RULE-ENGINE §8: rate limit is
		// evaluated BEFORE custom rules, so no rule can suppress it —
		// an allow rule never bypasses it either). Skipped for
		// allowlisted clients (allow entries skip nuisance controls).
		if ( null !== $this->rateLimiter && ! $allowlisted ) {
			$rl = $this->rateLimiter->check( $request, $verified );
			if ( null !== $rl->profile ) {
				// Pro field input: current bucket usage ratio 0..1.
				$signals['behavior.request_rate'] = $rl->usedRatio();
			}
			if ( [] !== $rl->adaptive ) {
				// Explainable adaptation (FREEMIUM §3.3): state, base,
				// effective capacity, observed pressure — never hidden.
				$trace['rate_limit_adaptive'] = $rl->adaptive;
			}
			if ( null !== $rl->storageError ) {
				$signals['rate_limit.storage_error'] = $rl->storageError;
				$trace['rate_limit'] = [ 'storage_error' => $rl->storageError, 'fail_open' => ( null !== $rl->profile && $rl->profile->failOpen ) ];
			}
			if ( $rl->limited && null !== $rl->profile ) {
				$trace['rate_limit'] = [
					'profile'     => $rl->profile->name,
					'backend'     => $this->rateLimiter->storage()->name(),
					'retry_after' => $rl->retryAfterSeconds,
				];
				// Escalation ladder (Pro): repeated 429s for the same
				// hashed client+profile climb 429 → challenge →
				// bounded restriction. Free = plain 429. Verified
				// browsers are never escalated (strikes cleared).
				$action = Decision::RATE_LIMIT;
				$reason = 'rate_limit_' . $rl->profile->name;
				$ttl    = $rl->retryAfterSeconds;
				if ( null !== $this->ladder ) {
					$step                    = $this->ladder->evaluate( $request, $rl->profile, $verified );
					$trace['escalation']     = $step['trail'];
					if ( 'challenge' === $step['action'] ) {
						$action = Decision::CHALLENGE;
						$reason = 'rate_limit_escalated_challenge';
					} elseif ( 'temporary_restrict' === $step['action'] ) {
						$action = Decision::TEMPORARY_RESTRICT;
						$reason = 'rate_limit_escalated_restrict';
						// Restriction TTL follows the ladder window.
						$ttl = (int) ( $step['trail']['window'] ?? 600 );
					}
				}
				return new Decision(
					action: $action,
					reasonCode: $reason,
					riskScore: $riskScore,
					matchedRuleIds: $matchedIds,
					signals: $signals,
					policyVersion: $this->policyVersion,
					dryRun: $dryRun,
					trace: $trace,
					retryAfter: $ttl,
				);
			}
			if ( null !== $rl->profile ) {
				$trace['rate_limit'] = [ 'profile' => $rl->profile->name, 'backend' => $this->rateLimiter->storage()->name() ];
			}
		}

		// Custom rules, priority order (ascending priority value first;
		// uuid tie-break so results never depend on DB row order).
		$sorted = $rules;
		usort( $sorted, static function ( StoredRule $a, StoredRule $b ): int {
			$byPriority = $a->priority <=> $b->priority;
			return 0 !== $byPriority ? $byPriority : strcmp( $a->uuid, $b->uuid );
		} );

		foreach ( $sorted as $rule ) {
			if ( ! $rule->enabled ) {
				continue;
			}
			// Rule expiry (M14): meta.expires_at (unix ts or datetime
			// string). Expired rules never match — live or simulated.
			// Unparseable values are ignored (no expiry), so a typo
			// cannot silently disable a rule either way.
			$expiresAt = $rule->meta['expires_at'] ?? null;
			if ( null !== $expiresAt && $this->clock !== null ) {
				$expTs = is_numeric( $expiresAt ) ? (int) $expiresAt : strtotime( (string) $expiresAt );
				if ( false !== $expTs && $expTs > 0 && $expTs <= $this->clock->now() ) {
					$trace['skipped_expired'][] = $rule->uuid;
					continue;
				}
			}
			if ( $this->matcher->matches( $rule->conditions, $request, $signals, $verified ) ) {
				// Verified browsers skip re-challenge only; block/rate
				// proposals from the same match still decide below.
				if ( $verified && Decision::CHALLENGE === $rule->action ) {
					$trace['skipped_verified_challenge'][] = $rule->uuid;
					continue;
				}
				$matchedIds[] = $rule->uuid;
				$trace['matched'][] = [
					'rule'   => $rule->uuid,
					'name'   => $rule->name,
					'action' => $rule->action,
					'dry'    => $rule->dryRun,
				];
				// Dry-run rules propose but never enforce, even when
				// global enforcement is on.
				$effectiveDryRun = $dryRun || $rule->dryRun;
				// Advanced challenge profile (Pro): per-rule difficulty/
				// TTL/attempts/cookie lifetime. Ignored on Free; values
				// are clamped even if a stored rule was hand-edited.
				$challengeProfile = [];
				// Per-rule challenge tuning ships in every edition: it is a
				// core firewall control, so it is never gated behind a licence.
				if (
					Decision::CHALLENGE === $rule->action
					&& isset( $rule->meta['challenge'] )
					&& is_array( $rule->meta['challenge'] )
				) {
					$challengeProfile = ChallengeProfile::sanitize( $rule->meta['challenge'] );
					if ( [] !== $challengeProfile ) {
						$trace['challenge_profile'] = $challengeProfile;
					}
				}
				// Global CAPTCHA fallback (M14): apply when the rule has
				// no provider of its own and the site configured one.
				if (
					Decision::CHALLENGE === $rule->action
					&& [] === $challengeProfile
					&& null !== $this->globalCaptcha
					&& null !== $this->entitlements
					&& $this->entitlements->can( 'challenge.captcha' )
				) {
					$challengeProfile = [
						'captcha_provider' => $this->globalCaptcha['provider'],
						'captcha_method'   => $this->globalCaptcha['method'],
					];
					$trace['challenge_captcha_global'] = $this->globalCaptcha['provider'];
				}
				return new Decision(
					action: $rule->action,
					reasonCode: 'rule_' . $rule->uuid,
					riskScore: $riskScore,
					matchedRuleIds: $matchedIds,
					signals: $signals,
					policyVersion: $this->policyVersion,
					dryRun: $effectiveDryRun,
					trace: $trace,
					challenge: $challengeProfile,
				);
			}
		}

		// Risk threshold (precedence step 6). High band proposes a
		// challenge (never an auto-block from score alone — FR-07).
		// Verified browsers skip re-challenge here too.
		if ( ! $allowlisted && $riskScore >= self::RISK_CHALLENGE_AT ) {
			$trace['risk'] = [ 'score' => $riskScore, 'band' => RiskScorer::band( $riskScore ) ];
			if ( ! $verified ) {
				return new Decision(
					action: Decision::CHALLENGE,
					reasonCode: 'risk_threshold',
					riskScore: $riskScore,
					matchedRuleIds: $matchedIds,
					signals: $signals,
					policyVersion: $this->policyVersion,
					dryRun: $dryRun,
					trace: $trace,
				);
			}
			$trace['skipped_verified_challenge'][] = 'risk_threshold';
		} elseif ( ! $allowlisted && $riskScore > 0 ) {
			$trace['risk'] = [ 'score' => $riskScore, 'band' => RiskScorer::band( $riskScore ) ];
		}

		// Safe default: allow through, recorded as monitor in M1 terms
		// (event action stays monitor until enforcement milestones).
		return new Decision(
			action: Decision::ALLOW,
			reasonCode: 'below_threshold',
			riskScore: $riskScore,
			matchedRuleIds: $matchedIds,
			signals: $signals,
			policyVersion: $this->policyVersion,
			dryRun: $dryRun,
			trace: $trace + [ 'default' => 'allow' ],
		);
	}
}
