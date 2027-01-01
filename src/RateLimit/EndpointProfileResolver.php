<?php
/**
 * Resolves the applicable profile for a request path.
 * Order: custom profiles (admin-defined, first match) then built-ins.
 * Custom profile count is entitlement-capped (FREEMIUM §3.3:
 * Free 3, Pro 25) — excess customs are ignored, never silently
 * promoted; built-ins always apply.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

use Dfence\Licensing\EntitlementService;
use Dfence\Licensing\Limits;

final class EndpointProfileResolver {

	/** @var EndpointProfile[] */
	private array $custom = [];

	/** @param array<int, array<string, mixed>> $customRows */
	public function __construct(
		private readonly EntitlementService $entitlements,
		array $customRows = [],
	) {
		// Pro is uncapped: Limits::ceiling(null) is PHP_INT_MAX, so every
		// stored profile is honoured instead of being truncated to the
		// Free default.
		$cap = Limits::ceiling( $this->entitlements->limit( 'ratelimit.profiles_max' ) );
		foreach ( array_slice( $customRows, 0, max( 0, $cap ) ) as $row ) {
			if ( is_array( $row ) ) {
				$this->custom[] = EndpointProfile::fromArray( $row );
			}
		}
	}

	public function resolve( string $path ): ?EndpointProfile {
		foreach ( $this->custom as $profile ) {
			if ( $profile->matches( $path ) ) {
				return $profile;
			}
		}
		foreach ( EndpointProfile::builtIns() as $profile ) {
			if ( $profile->matches( $path ) ) {
				return $profile;
			}
		}
		return null;
	}

	/** @return EndpointProfile[] */
	public function customProfiles(): array {
		return $this->custom;
	}
}
