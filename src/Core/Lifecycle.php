<?php
/**
 * Activation / deactivation / schema install.
 * Schema per docs/DATABASE.md §2; prepared statements only via dbDelta DDL.
 *
 * Single-site since 0.3.0: multisite support (network activation,
 * per-subsite provisioning) was removed, so activation only ever
 * provisions the current site.
 *
 * @package Dfence\Core
 */

declare(strict_types=1);

namespace Dfence\Core;

final class Lifecycle {

	public const SCHEMA_VERSION = 7;

	private const OPTION_SCHEMA   = 'dfence_schema_version';
	private const OPTION_SETTINGS = 'dfence_settings';

	/**
	 * Activation entry. `$network_wide` is accepted for compatibility
	 * with WordPress' plugin API but is ignored (single-site only).
	 *
	 * @param bool $network_wide
	 */
	public static function activate( bool $network_wide = false ): void {
		$installed = self::install_schema();
		if ( function_exists( 'wp_schedule_event' ) && ! wp_next_scheduled( 'dfence_cleanup_buckets' ) ) {
			wp_schedule_event( time(), 'hourly', 'dfence_cleanup_buckets' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
		}
		// dfence_daily_report is NOT scheduled here: it is only armed once
		// the admin opts in via Settings (Guideline 7 — no automatic
		// external contact without consent). See SettingsPage's report
		// handler, which schedules/clears the hook on toggle.
		if ( function_exists( 'wp_schedule_event' ) && ! wp_next_scheduled( 'dfence_attack_alerts' ) ) {
			wp_schedule_event( time() + 300, 'dfence_5min', 'dfence_attack_alerts' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
		}
		if ( function_exists( 'wp_schedule_event' ) && ! wp_next_scheduled( 'dfence_file_scan' ) ) {
			$scanAt = strtotime( 'tomorrow 03:37 UTC' );
			wp_schedule_event( false !== $scanAt ? $scanAt : time() + 3600, 'daily', 'dfence_file_scan' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- cron scheduling timestamp.
		}
		// Monitor-only default on first install: no blocking by surprise.
		// Fill only missing keys — $existing must be the left operand of
		// the array union, or PHP's `+` keeps the defaults' values for
		// every shared key and a reactivation silently resets mode,
		// trusted_proxies, rate_profiles and any other saved setting.
		$existing = get_option( self::OPTION_SETTINGS, false );
		if ( false === $existing || ! is_array( $existing ) ) {
			$existing = [];
		}
		$seed = $existing + [
			'mode'             => 'monitor',
			'retention_days'   => 7,
			'trusted_proxies'  => [],
			'rate_profiles'    => [],
			'store_raw_ip'     => false,
			'report_recipient' => 'admin',
			'report_opt_in'    => false,
			'policy_version'   => 1,
		];
		if ( $seed !== $existing ) {
			update_option( self::OPTION_SETTINGS, $seed, false );
		}
		// Only record the schema as installed once every table is
		// confirmed present. A partial/failed dbDelta() (e.g. a
		// restricted DB user, or an older MySQL rejecting an index)
		// must not be masked — plugins_loaded's upgrade check
		// (Plugin.php) will keep retrying on every request until it
		// succeeds, instead of leaving the site silently un-schema'd.
		if ( $installed ) {
			update_option( self::OPTION_SCHEMA, self::SCHEMA_VERSION, false );
		}
	}

	/**
	 * Deactivation entry: clear cron hooks. Data is intentionally kept —
	 * deactivation is not uninstall.
	 *
	 * @param bool $network_wide
	 */
	public static function deactivate( bool $network_wide = false ): void {
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( 'dfence_cleanup_buckets' );
			wp_clear_scheduled_hook( 'dfence_daily_report' );
			wp_clear_scheduled_hook( 'dfence_attack_alerts' );
			wp_clear_scheduled_hook( 'dfence_file_scan' );
		}
	}

	/**
	 * Creates/upgrades every Dfence table and reports whether all
	 * of them exist afterward. dbDelta() does not throw and does not
	 * return a reliable success signal, so callers must not assume a
	 * table exists just because this method was called.
	 */
	public static function install_schema(): bool {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$prefix          = $wpdb->prefix;
		$events_table    = $prefix . 'dfence_events';
		$rules_table     = $prefix . 'dfence_rules';
		$buckets_table   = $prefix . 'dfence_rate_buckets';
		$charset_collate = $wpdb->get_charset_collate();

		$events_sql = "CREATE TABLE {$events_table} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			request_id CHAR(36) NOT NULL,
			event_time DATETIME NOT NULL,
			action VARCHAR(20) NOT NULL DEFAULT 'monitor',
			reason_code VARCHAR(64) NOT NULL DEFAULT '',
			risk_score SMALLINT UNSIGNED NOT NULL DEFAULT 0,
			method VARCHAR(12) NOT NULL DEFAULT '',
			request_path VARCHAR(512) NOT NULL DEFAULT '',
			client_key CHAR(64) NOT NULL DEFAULT '',
			source_class VARCHAR(32) NOT NULL DEFAULT 'unknown',
			user_agent_class VARCHAR(64) NOT NULL DEFAULT '',
			rule_ids TEXT NULL,
			processing_us INT UNSIGNED NOT NULL DEFAULT 0,
			details_json TEXT NULL,
			PRIMARY KEY  (id),
			KEY event_time (event_time),
			KEY action_time (action, event_time),
			KEY reason_time (reason_code, event_time),
			KEY request_id (request_id)
		) {$charset_collate};";

		$rules_sql = "CREATE TABLE {$rules_table} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			rule_uuid CHAR(36) NOT NULL,
			name VARCHAR(191) NOT NULL DEFAULT '',
			enabled TINYINT(1) NOT NULL DEFAULT 0,
			priority INT NOT NULL DEFAULT 100,
			action VARCHAR(24) NOT NULL DEFAULT 'monitor',
			schema_version SMALLINT NOT NULL DEFAULT 1,
			conditions_json LONGTEXT NOT NULL,
			dry_run TINYINT(1) NOT NULL DEFAULT 1,
			meta_json TEXT NULL,
			match_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
			last_matched_at DATETIME NULL,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY rule_uuid (rule_uuid),
			KEY enabled_priority (enabled, priority)
		) {$charset_collate};";

		$buckets_sql = "CREATE TABLE {$buckets_table} (
			bucket_hash CHAR(64) NOT NULL,
			state_json TEXT NULL,
			expires_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY  (bucket_hash),
			KEY expires_at (expires_at)
		) {$charset_collate};";

		// v5: cidr_network/cidr_bits allow stored CIDR entries to be
		// enforced as ranges (an exact hash cannot represent a range).
		$restrictions_sql = "CREATE TABLE {$prefix}dfence_restrictions (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			subject_hash CHAR(64) NOT NULL,
			subject_type VARCHAR(16) NOT NULL DEFAULT 'ip',
			cidr_network VARCHAR(64) NULL,
			cidr_bits TINYINT UNSIGNED NULL,
			reason_code VARCHAR(64) NOT NULL DEFAULT '',
			starts_at DATETIME NOT NULL,
			expires_at DATETIME NULL,
			created_by BIGINT UNSIGNED NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			KEY subject_hash (subject_hash),
			KEY cidr_network (cidr_network),
			KEY expires_at (expires_at)
		) {$charset_collate};";

		// v6: daily aggregates (FREEMIUM §3.5) — counts only, kept beyond
		// the raw event retention window.
		$aggregates_sql = "CREATE TABLE {$prefix}dfence_aggregates (
			day DATE NOT NULL,
			total INT UNSIGNED NOT NULL DEFAULT 0,
			allowed INT UNSIGNED NOT NULL DEFAULT 0,
			challenged INT UNSIGNED NOT NULL DEFAULT 0,
			blocked INT UNSIGNED NOT NULL DEFAULT 0,
			rate_limited INT UNSIGNED NOT NULL DEFAULT 0,
			temporary_restrict INT UNSIGNED NOT NULL DEFAULT 0,
			monitored INT UNSIGNED NOT NULL DEFAULT 0,
			top_path VARCHAR(512) NOT NULL DEFAULT '',
			top_reason VARCHAR(64) NOT NULL DEFAULT '',
			updated_at DATE NOT NULL,
			PRIMARY KEY  (day)
		) {$charset_collate};";

		// v7: file-integrity findings (0.5.0, premium-only scanner) —
		// relative path + status only, never file contents.
		$fileChecks_sql = "CREATE TABLE {$prefix}dfence_file_checks (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			relative_path VARCHAR(512) NOT NULL DEFAULT '',
			status VARCHAR(16) NOT NULL DEFAULT 'ok',
			detail VARCHAR(512) NOT NULL DEFAULT '',
			scanned_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			KEY status_time (status, scanned_at),
			KEY path (relative_path(191))
		) {$charset_collate};";

		dbDelta( $events_sql );
		dbDelta( $rules_sql );
		dbDelta( $buckets_sql );
		dbDelta( $restrictions_sql );
		dbDelta( $aggregates_sql );
		dbDelta( $fileChecks_sql );

		foreach ( [ $events_table, $rules_table, $buckets_table, "{$prefix}dfence_restrictions", "{$prefix}dfence_aggregates", "{$prefix}dfence_file_checks" ] as $table ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- %s below is the prepared value; SHOW TABLES has no placeholder for the table name itself; this runs once per activation/upgrade, never per request, so caching does not apply.
			if ( (string) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) !== $table ) {
				return false;
			}
		}
		return true;
	}
}
