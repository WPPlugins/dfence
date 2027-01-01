<?php
/**
 * Daily aggregate rollup (FREEMIUM §3.5). Runs from the hourly cleanup
 * cron, builds the bucket for the previous UTC day from stored events,
 * and purges aggregate rows beyond the aggregates retention window.
 * Derived from the event log only (FR-09: never invented numbers);
 * idempotent (re-running rewrites the same bucket).
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

use Dfence\Licensing\EntitlementService;
use Dfence\Licensing\Limits;
use Dfence\Support\Clock;

final class AggregateRollup {

	public function __construct(
		private readonly EventRepository $events,
		private readonly AggregateRepository $aggregates,
		private readonly EntitlementService $entitlements,
		private readonly Clock $clock,
	) {}

	/**
	 * Aggregates retention in days. Free is ceilinged; Pro is unlimited,
	 * in which case it follows the configured event window (×4, min 90).
	 */
	public function aggregateDays(): int {
		$ceiling = $this->entitlements->limit( 'retention.aggregates_days_max' );
		if ( ! Limits::isUnlimited( $ceiling ) ) {
			return max( 1, (int) $ceiling );
		}
		$events = $this->entitlements->limit( 'retention.events_days_max' );
		return max( 90, ( Limits::isUnlimited( $events ) ? 90 : (int) $events ) * 4 );
	}

	/**
	 * Build (or rebuild) the aggregate bucket for one UTC day
	 * ('Y-m-d') from the event log. Returns the stored row summary.
	 *
	 * @return array<string, mixed>
	 */
	public function rollupDay( string $day ): array {
		$from = $day . ' 00:00:00';
		$to   = $day . ' 23:59:59';

		$counts = [ 'total' => 0 ];
		foreach ( [ 'allow', 'challenge', 'block', 'rate_limit', 'temporary_restrict', 'monitor' ] as $action ) {
			$counts[ $action ] = 0;
		}
		// Single grouped pass over the day's stored events.
		$perAction = $this->events->countsByActionBetween( $from, $to );
		foreach ( $perAction as $action => $n ) {
			if ( isset( $counts[ $action ] ) ) {
				$counts[ $action ] = $n;
			}
			$counts['total'] += $n;
		}

		$topPath   = $this->events->topPaths( 1, $from, $to )[0]['path'] ?? '';
		$topReason = $this->events->topReasons( 1, $from, $to )[0]['reason'] ?? '';

		$this->aggregates->record( $day, $counts, $topPath, $topReason );

		return $counts + [ 'day' => $day, 'top_path' => $topPath, 'top_reason' => $topReason ];
	}

	/** Roll up yesterday (UTC) and purge beyond the retention window. */
	/** @return array{rolled: int, purged: int} */
	public function run(): array {
		$yesterday = gmdate( 'Y-m-d', $this->clock->now() - 86400 ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC bucket date.
		$this->rollupDay( $yesterday );

		$cutoff = gmdate( 'Y-m-d', $this->clock->now() - ( $this->aggregateDays() * 86400 ) ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC retention cutoff.
		$purged = $this->aggregates->deleteBeforeDay( $cutoff );

		return [ 'rolled' => 1, 'purged' => $purged ];
	}
}
