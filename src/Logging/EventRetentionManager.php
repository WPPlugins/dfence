<?php
/**
 * Retention enforcement (M8, FREEMIUM §3.5, DATABASE §6).
 * Effective retention = min(admin setting, edition ceiling).
 * Purges in batches via the hourly cron; never during a request.
 * Returns deleted counts so callers can announce (never silent).
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

use Dfence\Licensing\EntitlementService;
use Dfence\Licensing\Limits;
use Dfence\Support\Clock;

final class EventRetentionManager {

	public function __construct(
		private readonly EventRepository $events,
		private readonly EntitlementService $entitlements,
		private readonly Clock $clock,
		private readonly int $configuredDays,
		private readonly ?AggregateRepository $aggregates = null,
	) {}

	/**
	 * Effective days: admin choice clamped to the edition ceiling.
	 * An unlimited ceiling (Pro) means the admin's value stands
	 * unclamped — never silently swapped for the Free default.
	 */
	public function effectiveDays(): int {
		$ceiling    = $this->entitlements->limit( 'retention.events_days_max' );
		$configured = max( 1, $this->configuredDays );
		return Limits::isUnlimited( $ceiling ) ? $configured : max( 1, min( $ceiling, $configured ) );
	}

	/**
	 * Run one purge pass (batched). Returns rows deleted.
	 * Safe to call repeatedly; each call deletes ≤ $batchSize rows.
	 */
	public function purgeOnce( int $batchSize = 500 ): int {
		$cutoffTs = $this->clock->now() - ( $this->effectiveDays() * 86400 );
		$cutoff   = gmdate( 'Y-m-d H:i:s', $cutoffTs ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from injected clock.
		$deleted  = $this->events->deleteBefore( $cutoff, $batchSize );

		// Aggregates outlive the event log and purge on their own longer
		// schedule. An unlimited ceiling follows the configured event
		// window (×4, floored at 90 days) instead of a hard cap.
		if ( null !== $this->aggregates ) {
			$days         = $this->aggregateDays();
			$aggregateCut = gmdate( 'Y-m-d', $this->clock->now() - ( max( 1, $days ) * 86400 ) ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC cutoff.
			$this->aggregates->deleteBeforeDay( $aggregateCut, $batchSize );
		}

		return $deleted;
	}

	/** Aggregates retention in days for this edition. */
	private function aggregateDays(): int {
		$ceiling = $this->entitlements->limit( 'retention.aggregates_days_max' );
		if ( ! Limits::isUnlimited( $ceiling ) ) {
			return max( 1, (int) $ceiling );
		}
		return max( 90, $this->effectiveDays() * 4 );
	}
}
