<?php
/**
 * Freemius-backed entitlements (FREEMIUM.md §4.3, M8).
 * Wraps the Freemius SDK (dfence_fs()) behind the facade.
 *
 * Fallback ladder (§4.3):
 *   1. Live Freemius state (plan/trial/license via SDK).
 *   2. Cached last-known entitlements (no expiry while unreachable).
 *   3. Free baseline (FreeEntitlements floor) — core protection
 *      always enforces; premium capabilities degrade off.
 * Never fail-open on protection; never fail-closed on the site.
 *
 * The SDK handle is injected as a duck-typed object (is_plan/is_trial
 * methods) so unit tests run WP-free with a fake; production passes
 * the real Freemius instance from Bootstrap when the SDK is present.
 *
 * @package Dfence\Licensing
 */

declare(strict_types=1);

namespace Dfence\Licensing;

final class FreemiusEntitlements implements EntitlementService {

	private const CACHE_KEY = 'fs_entitlement_cache';

	/** @var null|callable(string, mixed): void */
	private $cacheWriter;

	/** @var null|callable(string): mixed */
	private $cacheReader;

	/**
	 * @param object|null $fs Freemius SDK handle (duck-typed) or null when absent.
	 * @param null|callable(string, mixed): void $cacheWriter (key, value) => void
	 * @param null|callable(string): mixed $cacheReader (key) => mixed
	 */
	public function __construct(
		private readonly ?object $fs,
		private readonly FreeEntitlements $floor,
		?callable $cacheWriter = null,
		?callable $cacheReader = null,
	) {
		$this->cacheWriter = $cacheWriter;
		$this->cacheReader = $cacheReader;
	}

	public function edition(): string {
		$live = $this->liveEdition();
		if ( null !== $live ) {
			$this->remember( $live );
			return $live;
		}
		$cached = $this->recall();
		return null !== $cached ? $cached : $this->floor->edition();
	}

	/**
	 * Two-tier model (0.3.0): Free carries bounded quantities, Pro lifts
	 * every quantity ceiling. There is no third edition, so `can()` is
	 * simply floor-for-free / everything-for-pro.
	 */
	public function can( string $feature ): bool {
		$edition = $this->edition();
		if ( 'free' === $edition ) {
			return $this->floor->can( $feature );
		}
		return true;
	}

	public function limit( string $key ): ?int {
		$edition = $this->edition();
		if ( 'free' === $edition ) {
			return $this->floor->limit( $key );
		}
		return self::limitsFor( $edition )[ $key ] ?? null;
	}

	/**
	 * Plan limits per FREEMIUM §3. Pro is UNCAPPED: every key is null
	 * (unlimited). Free numbers live in FreeEntitlements.
	 *
	 * @return array<string, int|null>
	 */
	public static function limitsFor( string $edition ): array {
		return match ( $edition ) {
			'pro' => [
				'rules.max_count'               => null,
				'rules.max_conditions'          => null,
				'rules.max_depth'               => null,
				'retention.events_days_max'     => null,
				'retention.aggregates_days_max' => null,
				'ratelimit.profiles_max'        => null,
			],
			default => [],
		};
	}

	/** Live Freemius edition, or null when SDK absent/unreachable. */
	private function liveEdition(): ?string {
		if ( null === $this->fs ) {
			return null;
		}
		try {
			if ( method_exists( $this->fs, 'is_plan' ) && $this->fs->is_plan( 'pro' ) ) {
				return 'pro';
			}
			if ( method_exists( $this->fs, 'is_trial' ) && $this->fs->is_trial() ) {
				return 'pro';
			}
			// SDK answered and user is not on a paid plan/trial: free
			// is a *known* state (not a fallback guess).
			if ( method_exists( $this->fs, 'is_not_paying' ) ) {
				return $this->fs->is_not_paying() ? 'free' : 'pro';
			}
			return 'free';
		} catch ( \Throwable ) {
			return null;
		}
	}

	private function remember( string $edition ): void {
		if ( null !== $this->cacheWriter ) {
			( $this->cacheWriter )( self::CACHE_KEY, [
				'edition'    => $edition,
				'checked_at' => time(), // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cache timestamp only.
			] );
		}
	}

	private function recall(): ?string {
		if ( null === $this->cacheReader ) {
			return null;
		}
		$value = ( $this->cacheReader )( self::CACHE_KEY );
		if ( is_array( $value ) && isset( $value['edition'] ) && is_string( $value['edition'] ) ) {
			// Two-tier only: a cached "agency" from an older release must
			// not resurrect the removed tier — fall back to the floor.
			return in_array( $value['edition'], [ 'free', 'pro' ], true ) ? $value['edition'] : null;
		}
		return null;
	}
}
