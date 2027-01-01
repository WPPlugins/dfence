<?php
/**
 * One endpoint rate-limit profile (RATE-LIMITING.md §9: conservative,
 * endpoint-specific defaults; never one global threshold).
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class EndpointProfile {

	/**
	 * @param string $matchMode  'prefix' | 'contains' | 'exact'
	 * @param bool   $failOpen   True = backend failure allows the request
	 *                           (default). False only for explicitly
	 *                           configured critical endpoints.
	 */
	public function __construct(
		public readonly string $name,
		public readonly string $pathPattern,
		public readonly string $matchMode,
		public readonly int $capacity,
		public readonly float $refillPerSecond,
		public readonly int $ttlSeconds = 300,
		public readonly bool $failOpen = true,
	) {}

	public function matches( string $path ): bool {
		return match ( $this->matchMode ) {
			'exact'    => $path === $this->pathPattern,
			'contains' => str_contains( $path, $this->pathPattern ),
			default    => str_starts_with( $path, $this->pathPattern ),
		};
	}

	/**
	 * Built-in conservative defaults (monitor-mode onboarding:
	 * limits describe intent; enforcement stays dry-run until M4).
	 *
	 * @return self[]
	 */
	public static function builtIns(): array {
		return [
			new self( 'login', '/wp-login.php', 'contains', 10, 10 / 60 ),
			new self( 'xmlrpc', '/xmlrpc.php', 'contains', 30, 30 / 60 ),
			new self( 'rest', '/wp-json/', 'prefix', 120, 2.0 ),
			new self( 'admin_ajax', '/wp-admin/admin-ajax.php', 'contains', 120, 2.0 ),
			new self( 'checkout', '/checkout', 'contains', 60, 1.0 ),
			new self( 'frontend', '/', 'prefix', 600, 10.0 ),
		];
	}

	/**
	 * @param array<string, mixed> $row
	 */
	public static function fromArray( array $row ): self {
		return new self(
			name: (string) ( $row['name'] ?? 'custom' ),
			pathPattern: (string) ( $row['path'] ?? '/' ),
			matchMode: (string) ( $row['match'] ?? 'prefix' ),
			capacity: max( 1, (int) ( $row['capacity'] ?? 60 ) ),
			refillPerSecond: max( 0.01, (float) ( $row['refill_per_second'] ?? 1.0 ) ),
			ttlSeconds: max( 60, (int) ( $row['ttl_seconds'] ?? 300 ) ),
			failOpen: (bool) ( $row['fail_open'] ?? true ),
		);
	}
}
