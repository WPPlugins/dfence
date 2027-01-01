<?php
/**
 * Uninstall cleanup, shared by the .org artifact (uninstall.php, which
 * WordPress.org allows) and the Freemius deployment artifact (which
 * forbids uninstall.php — Freemius owns the uninstall hook, so cleanup
 * is registered on its `after_uninstall` event).
 *
 * Removes Dfence data only: all custom tables, settings,
 * schema/version options, the audit-failure counter, and the
 * Dfence transients (challenge state + adaptive windows).
 * Single-site since 0.3.0 (multisite support removed).
 *
 * @package Dfence\Core
 */

declare(strict_types=1);

namespace Dfence\Core;

final class Uninstaller {

	/** Entry point. Safe to call more than once (idempotent). */
	public static function run(): void {
		self::siteData();
	}

	/**
	 * WordPress uninstall-hook entry point (registered on deactivation).
	 *
	 * Why this exists (0.8.1 live finding): the Freemius
	 * `after_uninstall` callback alone never fires in a standard
	 * uninstall — the SDK constructs a fresh instance without loading
	 * our file, so the boot-time registration isn't present in that
	 * request, and data survived every delete flow (WP-CLI and GUI).
	 * WordPress, however, includes the plugin main file when a
	 * registered uninstall callback exists (plugin.php uninstall_plugin),
	 * which re-runs boot() and its after_uninstall registration.
	 *
	 * Chaining: invoke Freemius' own handler first (its current_filter
	 * at this point is `uninstall_{file}`, which it parses), then run
	 * cleanup. Cleanup is idempotent, so the after_uninstall callback
	 * firing run() in between is harmless.
	 */
	public static function runChained(): void {
		try {
			// Guarded by class_exists; any SDK-internal error must
			// never block cleanup (hence the catch below).
			if ( class_exists( 'Freemius' ) ) {
				\Freemius::_uninstall_plugin_hook();
			}
		} catch ( \Throwable ) {
			// Freemius' event/analytics must never block cleanup.
		}
		self::run();
	}

	private static function siteData(): void {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return;
		}

		$tables = [
			$wpdb->prefix . 'dfence_events',
			$wpdb->prefix . 'dfence_rules',
			$wpdb->prefix . 'dfence_rate_buckets',
			$wpdb->prefix . 'dfence_restrictions',
			$wpdb->prefix . 'dfence_aggregates',
			$wpdb->prefix . 'dfence_file_checks',
		];

		foreach ( $tables as $table ) {
			$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- uninstall cleanup; table name bound via %i.
		}

		delete_option( 'dfence_settings' );
		delete_option( 'dfence_schema_version' );
		delete_option( 'dfence_event_write_errors' );
		// Freemius-derived entitlement cache (M14: previously orphaned).
		delete_option( 'dfence_fs_entitlement_cache' );
		delete_option( 'fs_entitlement_cache' ); // legacy, pre-0.9.0 name

		// Two-factor secrets and recovery hashes live in user meta.
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- uninstall cleanup; pattern escaped + bound.
			$wpdb->prepare(
				"DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s",
				$wpdb->esc_like( 'dfence_2fa_' ) . '%'
			)
		);

		// Cron hooks are cleared on this site.
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( 'dfence_cleanup_buckets' );
			wp_clear_scheduled_hook( 'dfence_daily_report' );
			wp_clear_scheduled_hook( 'dfence_attack_alerts' );
			wp_clear_scheduled_hook( 'dfence_file_scan' );
		}

		// Adaptive baseline windows and challenge state live in
		// transients; remove them so uninstall leaves nothing behind.
		// Challenge state uses the `sp_ch_` prefix (M14: previously
		// missed by cleanup, contradicting "leaves nothing behind").
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- uninstall cleanup; patterns escaped + bound.
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
				$wpdb->esc_like( '_transient_dfence_' ) . '%',
				$wpdb->esc_like( '_transient_timeout_dfence_' ) . '%',
				$wpdb->esc_like( '_transient_sp_ch_' ) . '%',
				$wpdb->esc_like( '_transient_timeout_sp_ch_' ) . '%'
			)
		);
	}
}
