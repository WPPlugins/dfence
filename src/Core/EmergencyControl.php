<?php
/**
 * Emergency mode control (PRD FR-11): safe mode + time-limited
 * strict mode. State lives in the dfence_settings option
 * (non-autoloaded reads go through Bootstrap settings wrapper in
 * production; this class is storage-agnostic for tests).
 *
 * Safe mode: enforcement disabled, diagnostics retained. This is
 * THE recovery path — always reachable, always one action away.
 * Strict mode: enforcement on for a bounded TTL, auto-expiring —
 * an admin can never lock the site into strict mode forever.
 *
 * @package Dfence\Core
 */

declare(strict_types=1);

namespace Dfence\Core;

final class EmergencyControl {

	public const MODE_MONITOR     = 'monitor';
	public const MODE_ENFORCEMENT = 'enforcement';
	public const MODE_SAFE        = 'safe';

	/** Max strict-mode TTL (settings guardrail; spec: time-limited). */
	public const MAX_STRICT_SECONDS = 86400;

	/**
	 * @param array<string, mixed> $state Settings subset:
	 *   mode: monitor|enforcement|safe, strict_until: int (unix, 0=off)
	 */
	public function __construct(
		private array $state,
	) {}

	/** @return array<string, mixed> */
	public static function defaults(): array {
		return [
			'mode'         => self::MODE_MONITOR,
			'strict_until' => 0,
		];
	}

	/** Whether enforcement may fire right now (ignoring per-rule dry-run). */
	public function enforcementEnabled( int $now ): bool {
		$mode = $this->mode( $now );
		return self::MODE_ENFORCEMENT === $mode;
	}

	/** Effective mode at $now (expired strict falls back per base mode). */
	public function mode( int $now ): string {
		$base = (string) ( $this->state['mode'] ?? self::MODE_MONITOR );
		if ( self::MODE_SAFE === $base ) {
			return self::MODE_SAFE;
		}
		if ( $this->strictActive( $now ) ) {
			return self::MODE_ENFORCEMENT;
		}
		// monitor and enforcement pass through; strict expiry while
		// base=monitor returns to monitor (safe default).
		return in_array( $base, [ self::MODE_MONITOR, self::MODE_ENFORCEMENT ], true )
			? $base
			: self::MODE_MONITOR;
	}

	public function strictActive( int $now ): bool {
		$until = (int) ( $this->state['strict_until'] ?? 0 );
		return $until > $now;
	}

	public function strictRemainingSeconds( int $now ): int {
		$until = (int) ( $this->state['strict_until'] ?? 0 );
		return max( 0, $until - $now );
	}

	/** @return array{ok: bool, error: string} */
	public function enableSafeMode(): array {
		$this->state['mode']         = self::MODE_SAFE;
		$this->state['strict_until'] = 0;
		return [ 'ok' => true, 'error' => '' ];
	}

	/** @return array{ok: bool, error: string} */
	public function enableMonitorMode(): array {
		$this->state['mode']         = self::MODE_MONITOR;
		$this->state['strict_until'] = 0;
		return [ 'ok' => true, 'error' => '' ];
	}

	/**
	 * Time-limited strict mode. Rejects TTLs over the guardrail and
	 * non-positive values; expiry is automatic (checked per request).
	 *
	 * @return array{ok: bool, error: string}
	 */
	public function enableStrictMode( int $now, int $ttlSeconds ): array {
		if ( $ttlSeconds <= 0 || $ttlSeconds > self::MAX_STRICT_SECONDS ) {
			return [ 'ok' => false, 'error' => 'Strict mode duration must be between 1 second and 24 hours.' ];
		}
		$this->state['mode']         = self::MODE_ENFORCEMENT;
		$this->state['strict_until'] = $now + $ttlSeconds;
		return [ 'ok' => true, 'error' => '' ];
	}

	/** @return array<string, mixed> */
	public function state(): array {
		return $this->state;
	}
}
