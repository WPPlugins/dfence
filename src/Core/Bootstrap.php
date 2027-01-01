<?php
/**
 * Service wiring. Dependencies are injected so unit tests stay WP-free
 * (Clock / storage seams per AGENTS.md engineering approach).
 *
 * @package Dfence\Core
 */

declare(strict_types=1);

namespace Dfence\Core;

use Dfence\Challenge\ChallengeManager;
use Dfence\Challenge\TokenSigner;
use Dfence\Challenge\TransientChallengeStore;
use Dfence\Detection\CrawlerVerifier;
use Dfence\Detection\DetectorRunner;
use Dfence\Detection\NativeDnsResolver;
use Dfence\Firewall\PolicyEngine;
use Dfence\Firewall\RiskScorer;
use Dfence\Http\ResponseEmitter;
use Dfence\Licensing\FreeEntitlements;
use Dfence\Logging\EventLogger;
use Dfence\Logging\EventRepository;
use Dfence\RateLimit\BucketKeyFactory;
use Dfence\RateLimit\EndpointProfileResolver;
use Dfence\RateLimit\RateLimiter;
use Dfence\RateLimit\StorageFactory;
use Dfence\Admin\RulesController;
use Dfence\Rules\RuleMatcher;
use Dfence\Rules\RuleRepository;
use Dfence\Rules\RuleService;
use Dfence\Rules\RuleValidator;
use Dfence\Support\Clock;
use Dfence\Support\SystemClock;

final class Bootstrap {

	private Clock $clock;

	public function __construct( ?Clock $clock = null ) {
		$this->clock = $clock ?? new SystemClock();
	}

	public function clock(): Clock {
		return $this->clock;
	}

	public function eventRepository(): EventRepository {
		return new EventRepository();
	}

	public function eventRetentionManager(): \Dfence\Logging\EventRetentionManager {
		$settings = $this->settings();
		$days     = isset( $settings['retention_days'] ) ? (int) $settings['retention_days'] : 7;
		return new \Dfence\Logging\EventRetentionManager(
			$this->eventRepository(),
			$this->entitlements(),
			$this->clock,
			$days,
			$this->aggregateRepository()
		);
	}

	public function aggregateRepository(): \Dfence\Logging\AggregateRepository {
		return new \Dfence\Logging\AggregateRepository();
	}

	public function aggregateRollup(): \Dfence\Logging\AggregateRollup {
		return new \Dfence\Logging\AggregateRollup(
			$this->eventRepository(),
			$this->aggregateRepository(),
			$this->entitlements(),
			$this->clock
		);
	}

	public function reportMailer(): \Dfence\Logging\ReportMailer {
		return new \Dfence\Logging\ReportMailer(
			$this->eventRepository(),
			$this->aggregateRepository(),
			$this->entitlements(),
			$this->clock
		);
	}

	public function eventLogger(): EventLogger {
		// Salted client-key hashing: an unsalted sha256 of an IPv4
		// address is brute-forceable, so the logger gets a site key.
		// Raw IPs are stored ONLY when the Pro entitlement allows it
		// AND the admin opted in.
		$settings  = $this->settings();
		$storeRaw  = ! empty( $settings['store_raw_ip'] ) && $this->entitlements()->can( 'privacy.store_raw_ip' );
		return new EventLogger( $this->eventRepository(), $this->clock, $this->correlationHashingKey(), $storeRaw );
	}

	/**
	 * Key for event client_key derivation. Single-site only since
	 * 0.3.0 (multisite support removed): this is the site hash key.
	 */
	public function correlationHashingKey(): string {
		return $this->hashingKey();
	}

	/** IP/restriction hashing key (never output, never in JS). */
	public function hashingKey(): string {
		return $this->siteSecret( 'hash_key' );
	}

	public function restrictionsRepository(): \Dfence\Logging\RestrictionRepository {
		return new \Dfence\Logging\RestrictionRepository( $this->hashingKey() );
	}

	public function ruleRepository(): RuleRepository {
		return new RuleRepository();
	}

	public function rateLimiter(): RateLimiter {
		$settings = function_exists( 'get_option' ) ? get_option( 'dfence_settings', [] ) : [];
		$custom   = is_array( $settings ) && isset( $settings['rate_profiles'] ) && is_array( $settings['rate_profiles'] )
			? $settings['rate_profiles']
			: [];
		$storage = StorageFactory::create();
		return new RateLimiter(
			$storage,
			new EndpointProfileResolver( $this->entitlements(), $custom ),
			// M14: salt bucket keys with the site hash key (previously
			// unsalted sha256 — IPv4-space brute-forceable).
			new BucketKeyFactory( $this->hashingKey() ),
			$this->clock,
			$this->adaptiveThresholds()
		);
	}

	/** Adaptive baselines (Pro): disabled under the Free facade. */
	public function adaptiveThresholds(): \Dfence\RateLimit\AdaptiveThresholds {
		return new \Dfence\RateLimit\AdaptiveThresholds(
			$this->entitlements(),
			new \Dfence\RateLimit\TransientBaselineStore(),
		);
	}

	/**
	 * Effective settings for this site.
	 *
	 * @return array<string, mixed>
	 */
	public function settings(): array {
		$settings = function_exists( 'get_option' ) ? get_option( 'dfence_settings', [] ) : [];
		return is_array( $settings ) ? $settings : [];
	}

	/**
	 * Raw stored settings. Kept as the canonical write source: read
	 * paths and write paths must never diverge.
	 *
	 * @return array<string, mixed>
	 */
	public function blogSettings(): array {
		$settings = function_exists( 'get_option' ) ? get_option( 'dfence_settings', [] ) : [];
		return is_array( $settings ) ? $settings : [];
	}

	public function emergencyControl(): EmergencyControl {
		$settings = $this->settings();
		$state    = EmergencyControl::defaults();
		if ( isset( $settings['mode'] ) && is_string( $settings['mode'] ) ) {
			$state['mode'] = $settings['mode'];
		}
		if ( isset( $settings['strict_until'] ) ) {
			$state['strict_until'] = (int) $settings['strict_until'];
		}
		return new EmergencyControl( $state );
	}

	/** Persist emergency state back into dfence_settings (admin actions). */
	public function persistEmergency( EmergencyControl $control ): bool {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) ) {
			return false;
		}
		// Write the RAW blog settings, never the network-resolved view.
		$settings                          = $this->blogSettings();
		$settings['mode']                  = $control->state()['mode'] ?? EmergencyControl::MODE_MONITOR;
		$settings['strict_until']          = (int) ( $control->state()['strict_until'] ?? 0 );
		return (bool) update_option( 'dfence_settings', $settings, false );
	}

	public function challengeManager(): ChallengeManager {
		// Single-site only (multisite removed in 0.3.0): one signing key.
		// TokenSigner still accepts a key list, which keeps legacy
		// versioned cookies verifiable without extra wiring.
		$keys = [ TokenSigner::KEY_VERSION => $this->signingKey() ];
		return new ChallengeManager(
			new TokenSigner( $keys ),
			new TransientChallengeStore(),
			$this->clock
		);
	}

	public function responseEmitter(): ResponseEmitter {
		$emitter = new ResponseEmitter();
		$emitter->setChallengeManager( $this->challengeManager() );
		$emitter->setAdaptiveDifficulty( $this->adaptiveDifficulty() );
		$settings = $this->settings();
		$emitter->captchaSiteKey = (string) ( $settings['captcha_site_key'] ?? '' );
		return $emitter;
	}

	/** Server-side CAPTCHA verifier (secret read from settings, never rendered). */
	public function captchaVerifier(): callable {
		$verifier = new \Dfence\Challenge\CaptchaVerifier();
		return static fn ( string $provider, string $secret, string $token ): bool => $verifier->verify( $provider, $secret, $token );
	}

	/** CAPTCHA secret from settings (server-side only). */
	public function captchaSecret(): string {
		$settings = $this->settings();
		return (string) ( $settings['captcha_secret'] ?? '' );
	}

	/** Adaptive challenge difficulty (Pro): disabled under Free. */
	public function adaptiveDifficulty(): \Dfence\Challenge\AdaptiveDifficulty {
		return new \Dfence\Challenge\AdaptiveDifficulty(
			$this->entitlements(),
			new \Dfence\RateLimit\TransientEscalationStore(),
			$this->clock
		);
	}

	/**
	 * Server-side signing key (settings, non-autoloaded option).
	 * Generated once on first use; never output, never in JS.
	 */
	private function signingKey(): string {
		return $this->siteSecret( 'challenge_key' );
	}

	/** Get-or-create a 32-byte hex secret in the settings option. */
	private function siteSecret( string $name ): string {
		// Secrets are always blog-local (never network-resolved).
		$settings = $this->blogSettings();
		$key      = $settings[ $name ] ?? null;
		if ( is_string( $key ) && strlen( $key ) >= 32 ) {
			return $key;
		}
		$key = bin2hex( random_bytes( 32 ) );
		if ( function_exists( 'update_option' ) ) {
			$settings[ $name ] = $key;
			update_option( 'dfence_settings', $settings, false );
		}
		return $key;
	}

	/**
	 * Increment the policy version after any decision-affecting change
	 * (mode, rules, settings). Decisions record the version they were
	 * produced under, so this is what makes traces auditable.
	 */
	public static function bumpPolicyVersion(): void {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) ) {
			return;
		}
		// Raw read: bumping must never persist resolved network values.
		$settings = get_option( 'dfence_settings', [] );
		if ( ! is_array( $settings ) ) {
			$settings = [];
		}
		$settings['policy_version'] = (int) ( $settings['policy_version'] ?? 1 ) + 1;
		update_option( 'dfence_settings', $settings, false );
	}

	public function policyEngine(): PolicyEngine {
		// Resolved settings: a network mode lock applies here (and via
		// EmergencyControl); CAPTCHA keys are blog-local (never locked).
		$settings    = $this->settings();
		$monitorMode = 'monitor' === ( $settings['mode'] ?? 'monitor' );
		$policyVer   = isset( $settings['policy_version'] ) ? (int) $settings['policy_version'] : 1;
		$engine = new PolicyEngine(
			$this->matcher(),
			$monitorMode,
			max( 1, $policyVer ),
			$this->rateLimiter(),
			$this->emergencyControl(),
			$this->clock,
			$this->challengeManager(),
			$this->restrictionsRepository(),
			$this->escalationLadder(),
			$this->entitlements()
		);
		// Global CAPTCHA fallback (M14): only when entitled AND a site
		// key is configured (the widget cannot render without it).
		if (
			$this->entitlements()->can( 'challenge.captcha' )
			&& '' !== (string) ( $settings['captcha_site_key'] ?? '' )
		) {
			$provider = isset( $settings['captcha_provider'] ) && is_string( $settings['captcha_provider'] ) && '' !== $settings['captcha_provider']
				? $settings['captcha_provider']
				: 'turnstile';
			$engine->setGlobalCaptcha( [ 'provider' => $provider, 'method' => 'instead' ] );
		}
		// Global country lists (Pro, 0.5.0): only when entitled; the
		// engine re-checks the entitlement at decision time.
		if ( $this->entitlements()->can( 'geo.countries' ) ) {
			$engine->setCountryLists(
				self::countryList( $settings['geo_block_countries'] ?? [] ),
				self::countryList( $settings['geo_challenge_countries'] ?? [] )
			);
		}
		return $engine;
	}

	/**
	 * Normalise a stored country list setting to ISO codes.
	 *
	 * @param mixed $value
	 * @return string[]
	 */
	private static function countryList( $value ): array {
		$parts = is_array( $value )
			? $value
			: ( is_string( $value ) ? ( preg_split( '/[\s,;]+/', $value ) ?: [] ) : [] );
		$out = [];
		foreach ( $parts as $part ) {
			$code = strtoupper( trim( (string) $part ) );
			if ( (bool) preg_match( '/^[A-Z]{2}$/', $code ) ) {
				$out[ $code ] = true;
			}
		}
		return array_keys( $out );
	}

	/** Escalation ladder (Pro): disabled under the Free facade. */
	public function escalationLadder(): \Dfence\RateLimit\EscalationLadder {
		static $ladder = null;
		if ( null === $ladder ) {
			$ladder = new \Dfence\RateLimit\EscalationLadder(
				$this->entitlements(),
				new \Dfence\RateLimit\TransientEscalationStore(),
				new BucketKeyFactory( $this->hashingKey() ),
				$this->clock
			);
		}
		return $ladder;
	}

	private function matcher(): RuleMatcher {
		$matcher = new RuleMatcher( $this->entitlements() );
		// Regex operator ships in every edition (bounded: length caps +
		// catastrophic-backtracking heuristic in RegexOperator).
		$matcher->setRegexEvaluator( static fn ( string $p, string $s ): bool => \Dfence\Rules\RegexOperator::matches( $p, $s ) );
		return $matcher;
	}

	public function ruleService(): RuleService {
		// Simulation runs on a rule-only engine: no rate-limiter
		// consumption, no restriction lookups, no challenge state —
		// simulating a rule must never have side effects.
		return new RuleService(
			$this->ruleRepository(),
			new RuleValidator( $this->entitlements() ),
			$this->entitlements(),
			new PolicyEngine( $this->matcher(), true, 1, null, null, null, null, null, null, $this->entitlements() )
		);
	}

	public function rulesController(): RulesController {
		return new RulesController( $this->ruleService(), $this->ruleRepository(), $this->entitlements() );
	}

	/** Two-factor login (Free): enrollment + login interception. */
	public function twoFactor(): \Dfence\Auth\TwoFactor {
		return new \Dfence\Auth\TwoFactor( $this );
	}

	/** Hardening module (Pro): XML-RPC, enumeration, editor, headers, uploads. */
	public function hardening(): \Dfence\Hardening\Hardening {
		return new \Dfence\Hardening\Hardening( $this );
	}

	/** File-integrity scanner (compares files against wordpress.org checksums). */
	public function fileIntegrityScanner(): \Dfence\Integrity\FileIntegrityScanner {
		return new \Dfence\Integrity\FileIntegrityScanner( $this );
	}

	public function detectorRunner(): DetectorRunner {
		// DNS verdicts are transient-cached (positive and negative):
		// a bot-claimed request must never pay two uncached lookups.
		// Verified-crawler checks do PTR+forward lookups on the visitor IP,
		// which leaves the local resolver; opt-in only (off by default),
		// enabled in Settings > Network & proxies.
		$settings = $this->settings();
		$verify   = ! empty( $settings['crawler_verification'] );
		$verifier = $verify
			? new CrawlerVerifier( new \Dfence\Detection\CachedDnsResolver( new NativeDnsResolver() ) )
			: new CrawlerVerifier( new \Dfence\Detection\NullDnsResolver() );
		return DetectorRunner::defaults( $verifier );
	}

	public function riskScorer(): RiskScorer {
		return new RiskScorer();
	}

	public function entitlements(): \Dfence\Licensing\EntitlementService {
		// M8: Freemius-backed when the SDK is vendored + initialized
		// (dfence_fs() exists); otherwise the Free floor. The SDK
		// snippet + credentials land with the owner's Freemius
		// dashboard setup (FREEMIUM §4.2) — until then this resolves
		// to Free, which is the safe permanent baseline.
		$floor = new FreeEntitlements();
		if ( ! function_exists( 'dfence_fs' ) ) {
			return $this->filterEntitlements( $floor );
		}
		try {
			$fs = dfence_fs();
		} catch ( \Throwable ) {
			return $this->filterEntitlements( $floor );
		}
		if ( ! is_object( $fs ) ) {
			return $this->filterEntitlements( $floor );
		}
		$writer = static function ( string $key, mixed $value ): void {
			if ( function_exists( 'update_option' ) ) {
				update_option( 'dfence_' . $key, $value, false );
			}
		};
		$reader = static function ( string $key ): mixed {
			return function_exists( 'get_option' ) ? get_option( 'dfence_' . $key, null ) : null;
		};
		return $this->filterEntitlements( new \Dfence\Licensing\FreemiusEntitlements( $fs, $floor, $writer, $reader ) );
	}

	/**
	 * Optional entitlement override for local test harnesses and
	 * legitimate integrations. Opt-in only: a site must define
	 * DFENCE_ALLOW_ENTITLEMENT_OVERRIDE (wp-config/mu-plugin).
	 * Without it the filter never runs, so a normal install can never
	 * be silently upgraded. Never use this on production sites.
	 */
	private function filterEntitlements( \Dfence\Licensing\EntitlementService $service ): \Dfence\Licensing\EntitlementService {
		if ( ! defined( 'DFENCE_ALLOW_ENTITLEMENT_OVERRIDE' ) || ! DFENCE_ALLOW_ENTITLEMENT_OVERRIDE ) {
			return $service;
		}
		if ( ! function_exists( 'apply_filters' ) ) {
			return $service;
		}
		$filtered = apply_filters( 'dfence_entitlements', $service );
		return $filtered instanceof \Dfence\Licensing\EntitlementService ? $filtered : $service;
	}
}
