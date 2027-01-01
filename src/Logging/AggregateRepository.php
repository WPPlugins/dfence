<?php
/**
 * Daily event aggregates (FREEMIUM §3.5).
 *
 * The event log is purged on the edition retention schedule
 * (7 days Free / admin-chosen on Pro), but trend data must outlive it:
 * aggregates bucket counted events by UTC day and are kept for the
 * longer aggregates window (30 days Free / event-window ×4 on Pro).
 * Only counts and bounded top-N labels are stored — never
 * request values, IPs, or traces.
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

class AggregateRepository {

	public function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dfence_aggregates';
	}

	private function available(): bool {
		global $wpdb;
		return isset( $wpdb ) && $wpdb instanceof \wpdb;
	}

	/**
	 * Record one daily bucket (UTC day). $counts maps action =>
	 * non-challenge/block/rate outcomes are stored flatly; top labels
	 * are capped before insert by the caller.
	 *
	 * @param array<string, int|string> $counts
	 */
	public function record( string $day, array $counts, string $topPath, string $topReason ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$count = static function ( string $key ) use ( $counts ): int {
			return isset( $counts[ $key ] ) ? max( 0, (int) $counts[ $key ] ) : 0;
		};
		$ok = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'INSERT INTO %i (day, total, allowed, challenged, blocked, rate_limited, temporary_restrict, monitored, top_path, top_reason, updated_at) VALUES (%s,%d,%d,%d,%d,%d,%d,%d,%s,%s,%s) ON DUPLICATE KEY UPDATE total = VALUES(total), allowed = VALUES(allowed), challenged = VALUES(challenged), blocked = VALUES(blocked), rate_limited = VALUES(rate_limited), temporary_restrict = VALUES(temporary_restrict), monitored = VALUES(monitored), top_path = VALUES(top_path), top_reason = VALUES(top_reason), updated_at = VALUES(updated_at)',
				$this->table(),
				$day,
				$count( 'total' ),
				$count( 'allow' ),
				$count( 'challenge' ),
				$count( 'block' ),
				$count( 'rate_limit' ),
				$count( 'temporary_restrict' ),
				$count( 'monitor' ),
				substr( $topPath, 0, 512 ),
				substr( $topReason, 0, 64 ),
				$day
			)
		);
		return false !== $ok;
	}

	/** @return array<int, array<string, mixed>> Rows ascending by day. */
	public function recent( int $limit = 31 ): array {
		global $wpdb;
		if ( ! $this->available() ) {
			return [];
		}
		$limit = max( 1, min( 400, $limit ) );
		$rows  = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT day, total, allowed, challenged, blocked, rate_limited, temporary_restrict, monitored, top_path, top_reason FROM %i ORDER BY day DESC LIMIT %d',
				$this->table(),
				$limit
			),
			ARRAY_A
		);
		$rows = is_array( $rows ) ? $rows : [];
		return array_reverse( $rows );
	}

	/** Total limited outcomes (429/challenge/block/restrict) across stored days in a window ending at $untilDay (inclusive, 'Y-m-d'). */
	public function limitedTotal( string $fromDay, string $untilDay ): int {
		global $wpdb;
		if ( ! $this->available() ) {
			return 0;
		}
		$n = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT COALESCE(SUM(challenged + blocked + rate_limited + temporary_restrict), 0) FROM %i WHERE day >= %s AND day <= %s',
				$this->table(),
				$fromDay,
				$untilDay
			)
		);
		return is_numeric( $n ) ? (int) $n : 0;
	}

	/** One day's row, or null. @return array<string, mixed>|null */
	public function forDay( string $day ): ?array {
		global $wpdb;
		if ( ! $this->available() ) {
			return null;
		}
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT day, total, allowed, challenged, blocked, rate_limited, temporary_restrict, monitored, top_path, top_reason FROM %i WHERE day = %s',
				$this->table(),
				$day
			),
			ARRAY_A
		);
		return is_array( $row ) ? $row : null;
	}

	/**
	 * Per-column sums over a day window (inclusive).
	 *
	 * @return array{total: int, allowed: int, challenged: int, blocked: int, rate_limited: int, temporary_restrict: int, monitored: int}
	 */
	public function totalsBetween( string $fromDay, string $untilDay ): array {
		global $wpdb;
		$empty = [ 'total' => 0, 'allowed' => 0, 'challenged' => 0, 'blocked' => 0, 'rate_limited' => 0, 'temporary_restrict' => 0, 'monitored' => 0 ];
		if ( ! $this->available() ) {
			return $empty;
		}
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT COALESCE(SUM(total),0) AS total, COALESCE(SUM(allowed),0) AS allowed, COALESCE(SUM(challenged),0) AS challenged, COALESCE(SUM(blocked),0) AS blocked, COALESCE(SUM(rate_limited),0) AS rate_limited, COALESCE(SUM(temporary_restrict),0) AS temporary_restrict, COALESCE(SUM(monitored),0) AS monitored FROM %i WHERE day >= %s AND day <= %s',
				$this->table(),
				$fromDay,
				$untilDay
			),
			ARRAY_A
		);
		if ( ! is_array( $row ) ) {
			return $empty;
		}
		$out = [];
		foreach ( array_keys( $empty ) as $key ) {
			$out[ $key ] = (int) ( $row[ $key ] ?? 0 );
		}
		return $out;
	}

	/**
	 * Rows between two days (inclusive), ascending. No 400-row cap:
	 * the caller bounds the range (Pro aggregates: event window ×4, min 90).
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function between( string $fromDay, string $untilDay ): array {
		global $wpdb;
		if ( ! $this->available() ) {
			return [];
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT day, total, allowed, challenged, blocked, rate_limited, temporary_restrict, monitored, top_path, top_reason FROM %i WHERE day >= %s AND day <= %s ORDER BY day ASC',
				$this->table(),
				$fromDay,
				$untilDay
			),
			ARRAY_A
		);
		return is_array( $rows ) ? $rows : [];
	}

	/** Batched purge of aggregate rows older than $cutoffDay. */
	public function deleteBeforeDay( string $cutoffDay, int $batchSize = 500 ): int {
		global $wpdb;
		if ( ! $this->available() ) {
			return 0;
		}
		$batchSize = max( 1, min( 5000, $batchSize ) );
		$deleted   = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'DELETE FROM %i WHERE day < %s LIMIT %d',
				$this->table(),
				$cutoffDay,
				$batchSize
			)
		);
		return is_int( $deleted ) ? $deleted : 0;
	}
}
