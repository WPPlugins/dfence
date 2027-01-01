<?php
/**
 * Event storage. Prepared statements only (SECURITY.md mandatory rules);
 * table/column names come from $wpdb->prefix, never user input.
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

class EventRepository {

	/** @return string */
	public function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dfence_events';
	}

	/**
	 * @param array<string, mixed> $row Column => value (values are prepared).
	 * @return bool True when the row was inserted (or WP is unavailable in tests).
	 */
	public function insert( array $row ): bool {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return false;
		}
		// Table identifier via %i (WP 6.2+); every value is a placeholder.
		$result = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above.
			$wpdb->prepare(
				'INSERT INTO %i (request_id, event_time, action, reason_code, risk_score, method, request_path, client_key, source_class, user_agent_class, rule_ids, processing_us, details_json) VALUES (%s,%s,%s,%s,%d,%s,%s,%s,%s,%s,%s,%d,%s)',
				$this->table(),
				(string) ( $row['request_id'] ?? '' ),
				(string) ( $row['event_time'] ?? '' ),
				(string) ( $row['action'] ?? 'monitor' ),
				(string) ( $row['reason_code'] ?? '' ),
				(int) ( $row['risk_score'] ?? 0 ),
				(string) ( $row['method'] ?? '' ),
				(string) ( $row['request_path'] ?? '' ),
				(string) ( $row['client_key'] ?? '' ),
				(string) ( $row['source_class'] ?? 'unknown' ),
				(string) ( $row['user_agent_class'] ?? '' ),
				(string) ( $row['rule_ids'] ?? '' ),
				(int) ( $row['processing_us'] ?? 0 ),
				(string) ( $row['details_json'] ?? '' )
			)
		);
		if ( false === $result ) {
			self::noteWriteFailure();
		}
		return false !== $result;
	}

	/**
	 * Audit writes must not fail silently: a failed insert (storage
	 * issue, counter drift) increments a diagnostic counter shown in
	 * Settings. Never throws, never blocks the request.
	 */
	private static function noteWriteFailure(): void {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) ) {
			return;
		}
		$count = (int) get_option( 'dfence_event_write_errors', 0 );
		update_option( 'dfence_event_write_errors', min( 999999, $count + 1 ), false );
	}

	/** @return array<int, array<string, mixed>> */
	public function latest( int $limit = 50 ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [];
		}
		$limit = max( 1, min( 200, $limit ) );
		$rows  = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT id, request_id, event_time, action, reason_code, risk_score, method, request_path, source_class, user_agent_class, processing_us FROM %i ORDER BY id DESC LIMIT %d',
				$this->table(),
				$limit
			),
			ARRAY_A
		);
		return is_array( $rows ) ? $rows : [];
	}

	/**
	 * Batched retention purge (M8): delete events older than $cutoff
	 * (UTC 'Y-m-d H:i:s'), at most $batchSize per call so cleanup never
	 * locks large tables (DATABASE.md §6). Announced, never silent —
	 * callers log/notice the purge count.
	 *
	 * @return int Rows deleted.
	 */
	public function deleteBefore( string $cutoff, int $batchSize = 500 ): int {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return 0;
		}
		$batchSize = max( 1, min( 5000, $batchSize ) );
		$deleted   = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'DELETE FROM %i WHERE event_time < %s LIMIT %d',
				$this->table(),
				$cutoff,
				$batchSize
			)
		);
		return is_int( $deleted ) ? $deleted : 0;
	}

	/** @return array<int, array{path: string, n: int}> Top targeted paths (stored events only). */
	public function topPaths( int $limit = 10, ?string $since = null, ?string $until = null ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [];
		}
		$limit = max( 1, min( 50, $limit ) );
		if ( null !== $since && null !== $until ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT request_path AS path, COUNT(*) AS n FROM %i WHERE event_time >= %s AND event_time <= %s GROUP BY request_path ORDER BY n DESC LIMIT %d',
					$this->table(),
					$since,
					$until,
					$limit
				),
				ARRAY_A
			);
		} elseif ( null !== $since ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT request_path AS path, COUNT(*) AS n FROM %i WHERE event_time >= %s GROUP BY request_path ORDER BY n DESC LIMIT %d',
					$this->table(),
					$since,
					$limit
				),
				ARRAY_A
			);
		} else {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT request_path AS path, COUNT(*) AS n FROM %i GROUP BY request_path ORDER BY n DESC LIMIT %d',
					$this->table(),
					$limit
				),
				ARRAY_A
			);
		}
		$out  = [];
		if ( is_array( $rows ) ) {
			foreach ( $rows as $r ) {
				$out[] = [ 'path' => (string) $r['path'], 'n' => (int) $r['n'] ];
			}
		}
		return $out;
	}

	/** @return array<int, array{reason: string, n: int}> Top reason codes (stored events only). */
	public function topReasons( int $limit = 10, ?string $since = null, ?string $until = null ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [];
		}
		$limit = max( 1, min( 50, $limit ) );
		if ( null !== $since && null !== $until ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT reason_code AS reason, COUNT(*) AS n FROM %i WHERE event_time >= %s AND event_time <= %s GROUP BY reason_code ORDER BY n DESC LIMIT %d',
					$this->table(),
					$since,
					$until,
					$limit
				),
				ARRAY_A
			);
		} elseif ( null !== $since ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT reason_code AS reason, COUNT(*) AS n FROM %i WHERE event_time >= %s GROUP BY reason_code ORDER BY n DESC LIMIT %d',
					$this->table(),
					$since,
					$limit
				),
				ARRAY_A
			);
		} else {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT reason_code AS reason, COUNT(*) AS n FROM %i GROUP BY reason_code ORDER BY n DESC LIMIT %d',
					$this->table(),
					$limit
				),
				ARRAY_A
			);
		}
		$out  = [];
		if ( is_array( $rows ) ) {
			foreach ( $rows as $r ) {
				$out[] = [ 'reason' => (string) $r['reason'], 'n' => (int) $r['n'] ];
			}
		}
		return $out;
	}

	/** Challenge outcomes in range: [issued/passed/failed] style counts from stored actions. */
	/** @return array{challenged: int, blocked: int, rate_limited: int} */
	public function challengeStats( ?string $since = null ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [ 'challenged' => 0, 'blocked' => 0, 'rate_limited' => 0 ];
		}
		$rows = null !== $since
			? $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
				$wpdb->prepare(
					'SELECT action, COUNT(*) AS n FROM %i WHERE event_time >= %s AND action IN (%s,%s,%s) GROUP BY action',
					$this->table(),
					$since,
					'challenge',
					'block',
					'rate_limit'
				),
				ARRAY_A
			)
			: $wpdb->get_results(
				$wpdb->prepare(
					'SELECT action, COUNT(*) AS n FROM %i WHERE action IN (%s,%s,%s) GROUP BY action',
					$this->table(),
					'challenge',
					'block',
					'rate_limit'
				),
				ARRAY_A
			);
		$out = [ 'challenged' => 0, 'blocked' => 0, 'rate_limited' => 0 ];
		if ( is_array( $rows ) ) {
			foreach ( $rows as $r ) {
				switch ( (string) $r['action'] ) {
					case 'challenge':
						$out['challenged'] = (int) $r['n'];
						break;
					case 'block':
						$out['blocked'] = (int) $r['n'];
						break;
					case 'rate_limit':
						$out['rate_limited'] = (int) $r['n'];
						break;
				}
			}
		}
		return $out;
	}

	/**
	 * Filtered event listing for the Events page (M9, UI-UX §3).
	 * Server-side prepared query; cursor pagination by id DESC.
	 *
	 * @param array<string, mixed> $filters {action?: string, path_contains?: string, source?: string, risk_min?: int, before_id?: int, limit?: int}
	 * @return array<int, array<string, mixed>>
	 */
	// ---- shared filter builder (below) ----

	/**
	 * Shared WHERE builder for filtered()/paged()/countFiltered().
	 * Only fixed literal fragments are concatenated; every value is
	 * a bound placeholder. Datetime filters must be `Y-m-d H:i:s`.
	 *
	 * @param array<string, mixed> $filters
	 * @return array{0: string, 1: array<int, mixed>}
	 */
	private function buildWhere( array $filters ): array {
		global $wpdb;
		$where  = [];
		$params = [];
		if ( ! empty( $filters['action'] ) && is_string( $filters['action'] ) ) {
			$where[]  = 'action = %s';
			$params[] = $filters['action'];
		}
		if ( ! empty( $filters['path_contains'] ) && is_string( $filters['path_contains'] ) ) {
			$where[]  = 'request_path LIKE %s';
			$params[] = '%' . $wpdb->esc_like( $filters['path_contains'] ) . '%';
		}
		if ( ! empty( $filters['source'] ) && is_string( $filters['source'] ) ) {
			$where[]  = 'source_class = %s';
			$params[] = $filters['source'];
		}
		if ( ! empty( $filters['reason_code'] ) && is_string( $filters['reason_code'] ) ) {
			$where[]  = 'reason_code = %s';
			$params[] = substr( $filters['reason_code'], 0, 64 );
		}
		if ( ! empty( $filters['method'] ) && is_string( $filters['method'] ) ) {
			$where[]  = 'method = %s';
			$params[] = strtoupper( substr( $filters['method'], 0, 12 ) );
		}
		if ( ! empty( $filters['request_id'] ) && is_string( $filters['request_id'] ) ) {
			$where[]  = 'request_id = %s';
			$params[] = substr( $filters['request_id'], 0, 64 );
		}
		if ( isset( $filters['risk_min'] ) && (int) $filters['risk_min'] > 0 ) {
			$where[]  = 'risk_score >= %d';
			$params[] = (int) $filters['risk_min'];
		}
		foreach ( [ 'since' => 'event_time >= %s', 'until' => 'event_time <= %s' ] as $key => $fragment ) {
			if ( ! empty( $filters[ $key ] ) && is_string( $filters[ $key ] ) && self::validDatetime( $filters[ $key ] ) ) {
				$where[]  = $fragment;
				$params[] = $filters[ $key ];
			}
		}
		if ( isset( $filters['before_id'] ) && (int) $filters['before_id'] > 0 ) {
			$where[]  = 'id < %d';
			$params[] = (int) $filters['before_id'];
		}
		if ( isset( $filters['after_id'] ) && (int) $filters['after_id'] > 0 ) {
			$where[]  = 'id > %d';
			$params[] = (int) $filters['after_id'];
		}
		$whereSql = [] === $where ? '' : ' WHERE ' . implode( ' AND ', $where );
		return [ $whereSql, $params ];
	}

	private static function validDatetime( string $value ): bool {
		if ( 1 !== preg_match( '/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $value ) ) {
			return false;
		}
		$parsed = \DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', $value );
		return false !== $parsed;
	}

	/** @param array<string, mixed> $filters */
	public function countFiltered( array $filters = [] ): int {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return 0;
		}
		[ $whereSql, $params ] = $this->buildWhere( $filters );
		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery -- values bound; fragments fixed (see buildWhere).
		$sql   = $wpdb->prepare( 'SELECT COUNT(*) FROM %i' . $whereSql, array_merge( [ $this->table() ], $params ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber
		$count = $wpdb->get_var( $sql ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- prepared above (see disable note).
		// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery
		return is_numeric( $count ) ? (int) $count : 0;
	}

	/**
	 * Offset pagination with totals (sort whitelist only).
	 *
	 * @param array<string, mixed> $filters
	 * @return array{rows: array<int, array<string, mixed>>, total: int, page: int, pages: int, per_page: int}
	 */
	public function paged( array $filters = [], int $page = 1, int $perPage = 50, string $sort = 'id', string $dir = 'DESC' ): array {
		$perPage = max( 1, min( 200, $perPage ) );
		$total   = $this->countFiltered( $filters );
		$pages   = max( 1, (int) ceil( $total / $perPage ) );
		$page    = max( 1, min( $pages, $page ) );
		$offset  = ( $page - 1 ) * $perPage;

		$orderMap = [ 'id' => 'id', 'event_time' => 'event_time', 'risk_score' => 'risk_score' ];
		$order    = $orderMap[ strtolower( $sort ) ] ?? 'id';
		$dirSql   = 'ASC' === strtoupper( $dir ) ? 'ASC' : 'DESC';

		global $wpdb;
		$rows = [];
		if ( isset( $wpdb ) && $wpdb instanceof \wpdb ) {
			[ $whereSql, $params ] = $this->buildWhere( $filters );
			// Table + order fragments are whitelisted literals; values bound.
			// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery -- see buildWhere note.
			$sql = $wpdb->prepare(
				'SELECT id, request_id, event_time, action, reason_code, risk_score, method, request_path, source_class, user_agent_class, rule_ids, processing_us, details_json FROM %i' . $whereSql . ' ORDER BY ' . $order . ' ' . $dirSql . ', id DESC LIMIT %d OFFSET %d', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber
				array_merge( [ $this->table() ], $params, [ $perPage, $offset ] )
			);
			$found = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- prepared above (see disable note).
			// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery
			$rows = is_array( $found ) ? $found : [];
		}

		return [
			'rows'     => $rows,
			'total'    => $total,
			'page'     => $page,
			'pages'    => $pages,
			'per_page' => $perPage,
		];
	}

	public function filtered( array $filters = [] ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [];
		}
		[ $whereSql, $params ] = $this->buildWhere( $filters );
		$limit = isset( $filters['limit'] ) ? max( 1, min( 200, (int) $filters['limit'] ) ) : 50;
		$params[] = $limit;
		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Every filter VALUE is bound via %s/%d placeholders above; $whereSql concatenates only fixed literal fragments defined in this method (no user input reaches the SQL structure). Verified live against WP 6.8.3.
		$sql = $wpdb->prepare(
			'SELECT id, request_id, event_time, action, reason_code, risk_score, method, request_path, source_class, user_agent_class, rule_ids, processing_us, details_json FROM %i' . $whereSql . ' ORDER BY id DESC LIMIT %d', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- see disable note.
			array_merge( [ $this->table() ], $params )
		);
		$rows = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
		// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, PluginCheck.Security.DirectDB.UnescapedDBParameter
		return is_array( $rows ) ? $rows : [];
	}

	/**
	 * Counts of block/challenge/rate-limit decisions in a UTC window.
	 * Used by the instant attack alerts evaluator; daily aggregates are
	 * not granular enough, so this reads the event log directly with an
	 * index-friendly range.
	 *
	 * @return array{blocks:int, challenges:int, rate_limits:int, restricted:int, top_paths: array<int, array{n:int, path:string}>}
	 */
	public function spikeCounts( string $from, string $until ): array {
		$counts = [ 'blocks' => 0, 'challenges' => 0, 'rate_limits' => 0, 'restricted' => 0 ];
		$map    = [
			'block'              => 'blocks',
			'challenge'          => 'challenges',
			'rate_limit'         => 'rate_limits',
			'temporary_restrict' => 'restricted',
		];

		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return $counts + [ 'top_paths' => [] ];
		}
		// Fixed action set: literal placeholders keep the prepare()
		// argument count statically verifiable (Plugin Check).
		$rows    = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above with %i table binding.
			$wpdb->prepare(
				'SELECT action, COUNT(*) AS n FROM %i WHERE event_time >= %s AND event_time <= %s AND action IN (%s, %s, %s, %s) GROUP BY action',
				$this->table(),
				$from,
				$until,
				'block',
				'challenge',
				'rate_limit',
				'temporary_restrict'
			),
			ARRAY_A
		);
		if ( is_array( $rows ) ) {
			foreach ( $rows as $r ) {
				$action = (string) $r['action'];
				if ( isset( $map[ $action ] ) ) {
					$counts[ $map[ $action ] ] = (int) $r['n'];
				}
			}
		}

		return $counts + [ 'top_paths' => $this->topPaths( 3, $from, $until ) ];
	}

	/**
	 * Per-action counts inside a UTC datetime window (inclusive).
	 * Used by the daily aggregates rollup.
	 *
	 * @return array<string, int>
	 */
	public function countsByActionBetween( string $from, string $to ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [];
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT action, COUNT(*) AS n FROM %i WHERE event_time >= %s AND event_time <= %s GROUP BY action',
				$this->table(),
				$from,
				$to
			),
			ARRAY_A
		);
		$out = [];
		if ( is_array( $rows ) ) {
			foreach ( $rows as $r ) {
				$out[ (string) $r['action'] ] = (int) $r['n'];
			}
		}
		return $out;
	}

	/** @return array<string, int> */
	public function countsByAction(): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [];
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare( 'SELECT action, COUNT(*) AS n FROM %i GROUP BY action', $this->table() ),
			ARRAY_A
		);
		$out = [];
		if ( is_array( $rows ) ) {
			foreach ( $rows as $r ) {
				$out[ (string) $r['action'] ] = (int) $r['n'];
			}
		}
		return $out;
	}
}
