<?php
/**
 * Entitlements for the WordPress.org build.
 *
 * Guideline 5: the .org build is fully functional with no locked or
 * limited features, so this class imposes NO quantity ceilings and
 * denies nothing. Every capability whose code ships in the .org build
 * is available. The separately hosted premium build (Freemius) adds
 * modules that simply are not present here.
 *
 * @package Dfence\Licensing
 */

declare(strict_types=1);

namespace Dfence\Licensing;

final class FreeEntitlements implements EntitlementService {

	/**
	 * No quantity ceilings: the .org build must be fully functional
	 * (Guideline 5). Limits exist only to guard the request path.
	 *
	 * @var array<string, int|null>
	 */
	private const LIMITS = [
		'rules.max_count'               => null,
		'rules.max_conditions'          => null,
		'rules.max_depth'               => null,
		'retention.events_days_max'     => null,
		'retention.aggregates_days_max' => null,
		'ratelimit.profiles_max'        => null,
	];

	public function edition(): string {
		return 'free';
	}

	public function can( string $feature ): bool {
		// Nothing is gated in the .org build (Guideline 5): no licence
		// check exists here, so every shipped capability is available.
		unset( $feature );
		return true;
	}

	public function limit( string $key ): ?int {
		return self::LIMITS[ $key ] ?? null;
	}
}
