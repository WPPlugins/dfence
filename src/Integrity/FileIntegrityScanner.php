<?php
/**
 * Core file-integrity scan.
 *
 * Compares WordPress core files against the official checksum API
 * and installed plugin files against their wordpress.org checksums.
 * Read-only: files are hashed, never executed or modified.
 *
 * Findings are stored in dfence_file_checks as
 * (relative_path, status, detail, scanned_at); each run replaces the
 * previous run's rows.
 *
 * @package Dfence\Integrity
 */

declare(strict_types=1);

namespace Dfence\Integrity;

use Dfence\Core\Bootstrap;

final class FileIntegrityScanner {

	public const SETTING_ENABLED = 'file_scan_enabled';

	private const MAX_FILES     = 8000;
	private const MAX_FINDINGS  = 500;
	private const NONCE         = 'dfence_file_scan';
	private const MAX_SLUG_LEN  = 100;

	public function __construct(
		private readonly Bootstrap $bootstrap,
	) {}

	/* ---------------------------------------------------------------
	 * Entry points
	 * ------------------------------------------------------------- */

	public function register(): void {
		add_action( 'admin_post_dfence_file_scan', [ $this, 'handleRunPost' ] );
	}

	public function handleRunPost(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to run a file-integrity scan.', 'dfence' ) );
		}
		check_admin_referer( self::NONCE );
		$result = $this->run( 'manual' );
		$ok     = 'file_scan_done' === $result['reason'] ? 'file_scan_done' : 'file_scan_error';
		wp_safe_redirect( add_query_arg( 'sp_ok', $ok, admin_url( 'admin.php?page=dfence-settings' ) ) );
		exit;
	}

	/** Cron entry point (daily). */
	public function runScheduled(): void {
		$settings = $this->bootstrap->settings();
		if ( empty( $settings[ self::SETTING_ENABLED ] ) ) {
			return;
		}
		$this->run( 'scheduled' );
	}

	/* ---------------------------------------------------------------
	 * Scan
	 * ------------------------------------------------------------- */

	/**
	 * @return array{reason: string, checked: int, findings: int, new_findings: array<int, array{path:string, status:string, detail:string}>}
	 */
	public function run( string $trigger = 'manual' ): array {
		$findings = [];
		$checked  = 0;

		try {
			$version = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'version' ) : '';
			$core    = $this->fetchJson( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $version ) );
			// Shape: {"checksums": {"7.2": {path: md5, ...}}} — the
			// version key wraps the map (verified live, 0.5.0).
			$map = [];
			if ( isset( $core['checksums'] ) && is_array( $core['checksums'] ) ) {
				$inner = $core['checksums'][ $version ] ?? null;
				if ( is_array( $inner ) ) {
					$map = $inner;
				} elseif ( ! is_array( reset( $core['checksums'] ) ) ) {
					// Flat fallback (older/localized variants).
					$map = $core['checksums'];
				}
			}
			$abspath = defined( 'ABSPATH' ) ? (string) ABSPATH : '';
			if ( $abspath !== '' && [] !== $map ) {
				foreach ( $map as $path => $expected ) {
					if ( $checked >= self::MAX_FILES || count( $findings ) >= self::MAX_FINDINGS ) {
						break;
					}
					$path = (string) $path;
					// The core map also lists bundled plugins/themes
					// (hello, akismet, twenty-*). Those are covered by
					// the plugin sweep below — or legitimately absent —
					// so only true core paths belong here.
					if ( str_starts_with( $path, 'wp-content/plugins/' ) || str_starts_with( $path, 'wp-content/themes/' ) ) {
						continue;
					}
					$local = $abspath . $path;
					$status = $this->compareFile( $local, (string) $expected );
					$checked++;
					if ( 'ok' !== $status ) {
						$findings[] = [ $path, $status, 'core' ];
					}
				}
			}
		} catch ( \Throwable ) {
			// A failed official-API lookup must not fail closed: the
			// previous run's findings stay untouched.
			return [ 'reason' => 'core_fetch_failed', 'checked' => $checked, 'findings' => count( $findings ), 'new_findings' => [] ];
		}

		$pluginDirs = defined( 'WP_PLUGIN_DIR' ) ? [ (string) WP_PLUGIN_DIR ] : [];
		if ( defined( 'WPMU_PLUGIN_DIR' ) ) {
			$pluginDirs[] = (string) WPMU_PLUGIN_DIR;
		}

		foreach ( $pluginDirs as $base ) {
			if ( '' === $base || ! is_dir( $base ) ) {
				continue;
			}
			foreach ( (array) ( scandir( $base ) ?: [] ) as $entry ) {
				if ( '.' === $entry || '..' === $entry || $checked >= self::MAX_FILES ) {
					continue;
				}
				$slug = basename( $entry );
				if ( strlen( $slug ) > self::MAX_SLUG_LEN || ! preg_match( '/^[A-Za-z0-9._-]+$/', $slug ) ) {
					continue;
				}
				$dir = $base . DIRECTORY_SEPARATOR . $entry;
				if ( ! is_dir( $dir ) ) {
					continue;
				}
				$version = $this->pluginVersion( $dir );
				if ( '' === $version ) {
					continue;
				}
				try {
					$data = $this->fetchJson( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json' );
				} catch ( \Throwable ) {
					continue;
				}
				$files = isset( $data['files'] ) && is_array( $data['files'] ) ? $data['files'] : [];
				foreach ( $files as $rel => $expected ) {
					if ( $checked >= self::MAX_FILES || count( $findings ) >= self::MAX_FINDINGS ) {
						break 2;
					}
					$relPath = $slug . '/' . (string) $rel;
					$status  = $this->compareFile( $dir . DIRECTORY_SEPARATOR . str_replace( '/', DIRECTORY_SEPARATOR, (string) $rel ), (string) $expected );
					$checked++;
					if ( 'ok' !== $status ) {
						$findings[] = [ $relPath, $status, 'plugin:' . $slug ];
					}
				}
			}
		}

		$previous = $this->latestFindings( self::MAX_FINDINGS );

		$this->persist( $findings );

		/** @var array<int, array{path:string, status:string, detail:string}> $newFindings */
		$newFindings = [];
		$seen        = [];
		foreach ( $previous as $row ) {
			$seen[ $row['path'] . '|' . $row['status'] ] = true;
		}
		foreach ( $findings as [ $path, $status, $detail ] ) {
			if ( ! isset( $seen[ $path . '|' . $status ] ) ) {
				$newFindings[] = [ 'path' => $path, 'status' => $status, 'detail' => $detail ];
			}
		}

		// Notify on genuinely new findings (Pro + toggle; throttled).
		// Failures here must never fail the scan itself.
		try {
			$mailer = new ScanReportMailer( $this->bootstrap->entitlements(), $this->bootstrap->clock() );
			$mailer->notify( $this->bootstrap->settings(), $newFindings, $checked );
		} catch ( \Throwable ) {
			// Notification is best-effort.
		}

		return [
			'reason'       => 'file_scan_done',
			'checked'      => $checked,
			'findings'     => count( $findings ),
			'new_findings' => $newFindings,
		];
	}

	private function compareFile( string $local, string $expectedMd5 ): string {
		if ( ! is_file( $local ) ) {
			return 'missing';
		}
		$actual = @md5_file( $local ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- result checked below.
		if ( false === $actual ) {
			return 'unreadable';
		}
		return hash_equals( strtolower( trim( $expectedMd5 ) ), strtolower( $actual ) ) ? 'ok' : 'modified';
	}

	private function pluginVersion( string $pluginDir ): string {
		$candidates = glob( $pluginDir . '/*.php' ) ?: [];
		foreach ( $candidates as $file ) {
			$head = @file_get_contents( $file, false, null, 0, 8192 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- header-only read.
			if ( false === $head || false === strpos( $head, 'Plugin Name' ) ) {
				continue;
			}
			if ( preg_match( '/^\s*\*\s*Version:\s*(\S+)\s*$/m', $head, $m ) ) {
				return $m[1];
			}
		}
		return '';
	}

	/** @return array<string, mixed> */
	private function fetchJson( string $url ): array {
		$args = [
			'timeout' => 20,
			'headers' => [ 'Accept' => 'application/json' ],
		];
		$res  = function_exists( 'wp_remote_get' ) ? wp_remote_get( $url, $args ) : null;
		if ( ! is_array( $res ) || (int) wp_remote_retrieve_response_code( $res ) !== 200 ) {
			throw new \RuntimeException( 'checksum fetch failed' );
		}
		$decoded = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $decoded ) ) {
			throw new \RuntimeException( 'checksum payload invalid' );
		}
		return $decoded;
	}

	/** @param array<int, array{0: string, 1: string, 2: string}> $findings */
	private function persist( array $findings ): void {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return;
		}
		$table = $wpdb->prefix . 'dfence_file_checks'; // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prepared custom-table writes.
		$now   = gmdate( 'Y-m-d H:i:s', $this->bootstrap->clock()->now() ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC scan timestamp.


		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prepared custom-table write.

		// One row per prepared statement: the placeholder count then always
		// matches the argument count, statically verifiable.
		foreach ( $findings as [ $path, $status, $detail ] ) {
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prepared custom-table write.
				$wpdb->prepare(
					'INSERT INTO %i (relative_path, status, detail, scanned_at) VALUES (%s, %s, %s, %s)',
					$table,
					mb_substr( $path, 0, 512 ),
					$status,
					mb_substr( $detail, 0, 512 ),
					$now
				)
			);
		}
	}

	/* ---------------------------------------------------------------
	 * Read side (dashboard panel)
	 * ------------------------------------------------------------- */

	/**
	 * Latest findings, newest first.
	 *
	 * @return array<int, array{id:int, path:string, status:string, detail:string, scanned_at:string}>
	 */
	public function latestFindings( int $limit = 50 ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! $wpdb instanceof \wpdb ) {
			return [];
		}
		$table = $wpdb->prefix . 'dfence_file_checks';

		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prepared custom-table read.
			$wpdb->prepare(
				'SELECT id, relative_path, status, detail, scanned_at FROM %i ORDER BY id DESC LIMIT %d',
				$table,
				max( 1, min( 500, $limit ) )
			),
			ARRAY_A
		);
		$out = [];
		foreach ( is_array( $rows ) ? $rows : [] as $r ) {
			$out[] = [
				'id'         => (int) $r['id'],
				'path'       => (string) $r['relative_path'],
				'status'     => (string) $r['status'],
				'detail'     => (string) $r['detail'],
				'scanned_at' => (string) $r['scanned_at'],
			];
		}
		return $out;
	}

	public function lastScanAt(): string {
		$rows = $this->latestFindings( 1 );
		return [] === $rows ? '' : $rows[0]['scanned_at'];
	}

	public static function nonce(): string {
		return self::NONCE;
	}
}
