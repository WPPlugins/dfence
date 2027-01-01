<?php
/**
 * Rule storage (DATABASE.md §2 dfence_rules, schema v3).
 * Prepared statements only; identifiers via %i. Dry-run defaults ON
 * at the column level — a rule can never enforce by accident.
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

class RuleRepository {

	/**
	 * Enabled rules are read on EVERY request by the pipeline. The
	 * query result is object-cached and invalidated on any mutation;
	 * match counters are intentionally not part of the cached shape
	 * (they change per match and are admin-display only).
	 */
	private const CACHE_KEY = 'dfence_enabled_rules_v1';
	private const CACHE_TTL = 300;

	public function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dfence_rules';
	}

	private function available(): bool {
		global $wpdb;
		return isset( $wpdb ) && $wpdb instanceof \wpdb;
	}

	/** @return StoredRule[] Enabled rules in priority order. */
	public function enabledRules(): array {
		if ( function_exists( 'wp_cache_get' ) ) {
			$cached = wp_cache_get( self::CACHE_KEY, 'dfence' );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}
		$rules = array_values( array_filter( $this->all(), static fn ( StoredRule $r ): bool => $r->enabled ) );
		if ( function_exists( 'wp_cache_set' ) ) {
			wp_cache_set( self::CACHE_KEY, $rules, 'dfence', self::CACHE_TTL );
		}
		return $rules;
	}

	private function flushCache(): void {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( self::CACHE_KEY, 'dfence' );
			wp_cache_delete( self::CACHE_KEY . '_count', 'dfence' );
		}
	}

	/** @return StoredRule[] All rules in priority order. */
	public function all(): array {
		global $wpdb;
		if ( ! $this->available() ) {
			return [];
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT rule_uuid, name, enabled, priority, action, conditions_json, dry_run, meta_json, match_count, last_matched_at FROM %i ORDER BY priority ASC, rule_uuid ASC',
				$this->table()
			),
			ARRAY_A
		);
		if ( ! is_array( $rows ) ) {
			return [];
		}
		$out = [];
		foreach ( $rows as $row ) {
			if ( is_array( $row ) ) {
				$out[] = self::rowToRule( $row );
			}
		}
		return $out;
	}

	public function find( string $uuid ): ?StoredRule {
		global $wpdb;
		if ( ! $this->available() ) {
			return null;
		}
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT rule_uuid, name, enabled, priority, action, conditions_json, dry_run, meta_json, match_count, last_matched_at FROM %i WHERE rule_uuid = %s',
				$this->table(),
				$uuid
			),
			ARRAY_A
		);
		return is_array( $row ) ? self::rowToRule( $row ) : null;
	}

	public function insert( StoredRule $rule ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$now = gmdate( 'Y-m-d H:i:s' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC storage.
		$ok  = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'INSERT INTO %i (rule_uuid, name, enabled, priority, action, schema_version, conditions_json, dry_run, meta_json, match_count, created_at, updated_at) VALUES (%s,%s,%d,%d,%s,%d,%s,%d,%s,%d,%s,%s)',
				$this->table(),
				$rule->uuid,
				$rule->name,
				$rule->enabled ? 1 : 0,
				$rule->priority,
				$rule->action,
				RuleSchema::VERSION,
				(string) json_encode( $rule->conditions ),
				$rule->dryRun ? 1 : 0,
				(string) json_encode( $rule->meta ),
				$rule->matchCount,
				$now,
				$now
			)
		);
		$this->flushCache();
		return false !== $ok;
	}

	public function update( StoredRule $rule ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$now = gmdate( 'Y-m-d H:i:s' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC storage.
		$ok  = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'UPDATE %i SET name = %s, enabled = %d, priority = %d, action = %s, conditions_json = %s, dry_run = %d, meta_json = %s, updated_at = %s WHERE rule_uuid = %s',
				$this->table(),
				$rule->name,
				$rule->enabled ? 1 : 0,
				$rule->priority,
				$rule->action,
				(string) json_encode( $rule->conditions ),
				$rule->dryRun ? 1 : 0,
				(string) json_encode( $rule->meta ),
				$now,
				$rule->uuid
			)
		);
		$this->flushCache();
		return false !== $ok;
	}

	public function delete( string $uuid ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$ok = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare( 'DELETE FROM %i WHERE rule_uuid = %s', $this->table(), $uuid )
		);
		$this->flushCache();
		return false !== $ok;
	}

	/**
	 * Paged listing with whitelisted filters/sort (admin UI).
	 *
	 * @param array<string, mixed> $filters {action?, enabled?, dry_run?, search?}
	 * @return array{rows: StoredRule[], total: int, page: int, pages: int, per_page: int}
	 */
	public function paged( array $filters = [], string $sort = 'priority', string $dir = 'ASC', int $page = 1, int $perPage = 25 ): array {
		$perPage = max( 1, min( 200, $perPage ) );
		$total   = $this->countFiltered( $filters );
		$pages   = max( 1, (int) ceil( $total / $perPage ) );
		$page    = max( 1, min( $pages, $page ) );
		$offset  = ( $page - 1 ) * $perPage;

		$orderMap = [
			'priority'       => 'priority',
			'name'           => 'name',
			'match_count'    => 'match_count',
			'last_matched_at' => 'last_matched_at',
			'created_at'     => 'created_at',
		];
		$order  = $orderMap[ strtolower( $sort ) ] ?? 'priority';
		$dirSql = 'DESC' === strtoupper( $dir ) ? 'DESC' : 'ASC';

		global $wpdb;
		$rows = [];
		if ( $this->available() ) {
			$conds = [];
			if ( ! empty( $filters['action'] ) && is_string( $filters['action'] ) && in_array( $filters['action'], RuleSchema::ACTIONS, true ) ) {
				$conds[] = $wpdb->prepare( 'action = %s', $filters['action'] ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- fragment for inline prepare below.
			}
			if ( isset( $filters['enabled'] ) ) {
				$conds[] = $wpdb->prepare( 'enabled = %d', $filters['enabled'] ? 1 : 0 );
			}
			if ( isset( $filters['dry_run'] ) ) {
				$conds[] = $wpdb->prepare( 'dry_run = %d', $filters['dry_run'] ? 1 : 0 );
			}
			if ( ! empty( $filters['search'] ) && is_string( $filters['search'] ) ) {
				$conds[] = $wpdb->prepare( 'name LIKE %s', '%' . $wpdb->esc_like( substr( $filters['search'], 0, 100 ) ) . '%' );
			}
			$whereSql = [] === $conds ? '' : ' WHERE ' . implode( ' AND ', $conds );
			// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- fragments above are prepare()-built per condition (values bound); only whitelisted structure is concatenated.
			$found = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT rule_uuid, name, enabled, priority, action, conditions_json, dry_run, meta_json, match_count, last_matched_at FROM %i' . $whereSql . ' ORDER BY ' . $order . ' ' . $dirSql . ', rule_uuid ASC LIMIT %d OFFSET %d',
					$this->table(),
					$perPage,
					$offset
				),
				ARRAY_A
			);
			// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery
			if ( is_array( $found ) ) {
				foreach ( $found as $row ) {
					$rows[] = self::rowToRule( $row );
				}
			}
		}
		return [
			'rows'     => $rows,
			'total'    => $total,
			'page'     => $page,
			'pages'    => $pages,
			'per_page' => $perPage,
		];
	}

	/** @param array<string, mixed> $filters */
	public function countFiltered( array $filters = [] ): int {
		global $wpdb;
		if ( ! $this->available() ) {
			return 0;
		}
		$conds = [];
		if ( ! empty( $filters['action'] ) && is_string( $filters['action'] ) && in_array( $filters['action'], RuleSchema::ACTIONS, true ) ) {
			$conds[] = $wpdb->prepare( 'action = %s', $filters['action'] );
		}
		if ( isset( $filters['enabled'] ) ) {
			$conds[] = $wpdb->prepare( 'enabled = %d', $filters['enabled'] ? 1 : 0 );
		}
		if ( isset( $filters['dry_run'] ) ) {
			$conds[] = $wpdb->prepare( 'dry_run = %d', $filters['dry_run'] ? 1 : 0 );
		}
		if ( ! empty( $filters['search'] ) && is_string( $filters['search'] ) ) {
			$conds[] = $wpdb->prepare( 'name LIKE %s', '%' . $wpdb->esc_like( substr( $filters['search'], 0, 100 ) ) . '%' );
		}
		$whereSql = [] === $conds ? '' : ' WHERE ' . implode( ' AND ', $conds );
		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- see paged() note.
		$n = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i' . $whereSql, $this->table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline with %i binding.
		// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery
		return is_numeric( $n ) ? (int) $n : 0;
	}

	public function setDryRun( string $uuid, bool $dryRun ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$now = gmdate( 'Y-m-d H:i:s' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC storage.
		$ok  = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'UPDATE %i SET dry_run = %d, updated_at = %s WHERE rule_uuid = %s',
				$this->table(),
				$dryRun ? 1 : 0,
				$now,
				$uuid
			)
		);
		$this->flushCache();
		return false !== $ok;
	}

	public function setEnabled( string $uuid, bool $enabled ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$now = gmdate( 'Y-m-d H:i:s' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC storage.
		$ok  = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'UPDATE %i SET enabled = %d, updated_at = %s WHERE rule_uuid = %s',
				$this->table(),
				$enabled ? 1 : 0,
				$now,
				$uuid
			)
		);
		$this->flushCache();
		return false !== $ok;
	}

	/** Atomic match-counter bump (single UPDATE, prepared). */
	public function recordMatch( string $uuid, int $now ): void {
		global $wpdb;
		if ( ! $this->available() ) {
			return;
		}
		$when = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'UPDATE %i SET match_count = match_count + 1, last_matched_at = %s WHERE rule_uuid = %s',
				$this->table(),
				$when,
				$uuid
			)
		);
	}

	/** @return int Number of stored rules (for entitlement counts). */
	public function count(): int {
		global $wpdb;
		if ( ! $this->available() ) {
			return 0;
		}
		// Cached with the enabled-rules list (same group, flushed on
		// every write via flushCache()).
		if ( function_exists( 'wp_cache_get' ) ) {
			$cached = wp_cache_get( self::CACHE_KEY . '_count', 'dfence' );
			if ( false !== $cached ) {
				return (int) $cached;
			}
		}
		$n = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $this->table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline with %i binding; result cached below.
		$n = is_numeric( $n ) ? (int) $n : 0;
		if ( function_exists( 'wp_cache_set' ) ) {
			wp_cache_set( self::CACHE_KEY . '_count', $n, 'dfence', self::CACHE_TTL );
		}
		return $n;
	}

	/** @param array<string, mixed> $row */
	private static function rowToRule( array $row ): StoredRule {
		if ( isset( $row['meta_json'] ) && is_string( $row['meta_json'] ) && '' !== $row['meta_json'] ) {
			$meta = json_decode( $row['meta_json'], true );
			$row['details'] = is_array( $meta ) ? $meta : [];
		}
		return StoredRule::fromRow( $row );
	}
}
