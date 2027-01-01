<?php
/**
 * Minimal read-only dashboard (Milestone 1: posture + latest events).
 * Capability-checked, all output escaped; log values are untrusted text.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;
use Dfence\Core\EmergencyControl;
use Dfence\Logging\EventRepository;

final class AdminMenu {

	public function __construct(
		private readonly Bootstrap $bootstrap,
		private readonly EventRepository $events,
	) {}

	// Registration lives in AdminShell (top-level menu since M9);
	// render() below is invoked through the shell submenu.

	public function render(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}

		$counts = $this->events->countsByAction();

		// Latest events uses the same paged query as the Events screen
		// (windowed pager + per-page), scoped to the dashboard slug.
		$dashPage = isset( $_GET['sp_dash_page'] ) ? (int) wp_unslash( $_GET['sp_dash_page'] ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int, clamped in repository.
		$dashPer  = isset( $_GET['sp_dash_per'] ) ? (int) wp_unslash( $_GET['sp_dash_per'] ) : 25; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- whitelist below.
		$dashPer  = in_array( $dashPer, [ 10, 25, 50, 100 ], true ) ? $dashPer : 25;
		$paged    = $this->events->paged( [], $dashPage, $dashPer, 'id', 'DESC' );
		$rows     = $paged['rows'];

		echo '<div class="wrap sp-admin"><div class="sp-shell">';
		echo '<a class="skip-link screen-reader-text" href="#sp-main">' . esc_html__( 'Skip to Dfence content', 'dfence' ) . '</a>';
		( new PostureBar( $this->bootstrap ) )->render();
		echo '<main id="sp-main" class="sp-main">';

		echo '<div class="sp-page-head"><div>';
		echo '<h1>' . esc_html__( 'Dfence', 'dfence' ) . '</h1>';
		echo '<p class="sp-page-sub">' . esc_html__( 'Monitor-first firewall. Decisions are logged with trace; enforcement is off until you enable it. wp-admin is never blocked.', 'dfence' ) . '</p>';
		echo '</div></div>';

		$this->renderNotices();

		echo '<div class="sp-grid">';

		// KPI row (7 metrics → 4 across the top row, remainder in Analytics).
		$this->renderKpis();

		// Main column: trends chart. Side column: mode, analytics, counts.
		echo '<section class="sp-card sp-col-8 sp-fill">';
		echo '<div class="sp-card-header"><h2 class="sp-card-title">' . esc_html__( 'Trends (daily aggregates)', 'dfence' ) . '</h2>';
		echo '<p class="sp-card-description">' . esc_html( sprintf(
			/* translators: %d: aggregates retention days. */
			__( 'Last %d days kept as daily aggregates (raw events purge sooner).', 'dfence' ),
			$this->bootstrap->aggregateRollup()->aggregateDays()
		) ) . '</p></div>';
		echo '<div class="sp-card-content">';
		$this->renderTrendsBody();
		echo '</div></section>';

		echo '<div class="sp-col-4 sp-side-stack">';
		$this->renderEmergencyControls();
		$this->renderAnalytics();
		$this->renderEventsByAction( $counts );
		echo '</div>';

		// Ranked lists, paired.
		$this->renderTopLists();

		// Latest events: full-width table card with pager + per-page.
		echo '<section class="sp-card sp-col-12">';
		echo '<div class="sp-card-header" style="display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap">';
		echo '<h2 class="sp-card-title">' . esc_html__( 'Latest events', 'dfence' ) . '</h2>';
		echo '<form method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '" style="display:flex;gap:8px;align-items:center">';
		echo '<input type="hidden" name="page" value="dfence">';
		echo '<label for="sp-dash-per" style="font-size:13px;font-weight:600">' . esc_html__( 'Per page', 'dfence' ) . '</label>';
		echo '<select id="sp-dash-per" name="sp_dash_per" onchange="this.form.submit()">';
		foreach ( [ 10, 25, 50, 100 ] as $opt ) {
			echo '<option value="' . esc_attr( (string) $opt ) . '"' . selected( $dashPer, $opt, false ) . '>' . esc_html( (string) $opt ) . '</option>';
		}
		echo '</select></form>';
		echo '</div>';
		echo '<div class="sp-card-content">';
		if ( [] === $rows ) {
			echo '<p>' . esc_html__( 'No events yet. Browse the site, then reload this page.', 'dfence' ) . '</p>';
		} else {
			$total = (int) $paged['total'];
			$from  = $total > 0 ? ( (int) $paged['page'] - 1 ) * $dashPer + 1 : 0;
			$to    = min( $total, (int) $paged['page'] * $dashPer );
			echo '<p style="margin-top:0">' . esc_html( sprintf(
				/* translators: 1: first row, 2: last row, 3: total matching events. */
				__( 'Showing %1$s–%2$s of %3$s events', 'dfence' ),
				number_format_i18n( $from ),
				number_format_i18n( $to ),
				number_format_i18n( $total )
			) ) . '</p>';
			echo '<div class="sp-tblwrap"><table class="widefat striped"><thead><tr>';
			foreach ( [ 'Time (UTC)', 'Action', 'Reason', 'Risk', 'Method', 'Path', 'Source', 'User agent' ] as $h ) {
				echo '<th scope="col">' . esc_html( $h ) . '</th>';
			}
			echo '</tr></thead><tbody>';
			foreach ( $rows as $row ) {
				echo '<tr>';
				foreach ( [ 'event_time', 'action', 'reason_code', 'risk_score', 'method', 'request_path', 'source_class', 'user_agent_class' ] as $col ) {
					$val = (string) ( $row[ $col ] ?? '' );
					if ( 'action' === $col && '' !== $val ) {
						echo '<td><span class="sp-action-badge sp-action-' . esc_attr( $val ) . '">' . esc_html( $val ) . '</span></td>';
					} else {
						echo '<td>' . esc_html( $val ) . '</td>';
					}
				}
				echo '</tr>';
			}
			echo '</tbody></table></div>';
			$this->renderLatestPager( $paged, $dashPer );
		}
		echo '</div></section>';

		echo '</div>'; // .sp-grid
		echo '</main></div></div>';
	}

	/**
	 * Windowed pager for the dashboard Latest events card.
	 * Same pattern as EventsPage::renderPager, scoped to this screen.
	 *
	 * @param array<string, mixed> $paged
	 */
	private function renderLatestPager( array $paged, int $perPage ): void {
		$page  = (int) ( $paged['page'] ?? 1 );
		$pages = (int) ( $paged['pages'] ?? 1 );
		if ( $pages < 2 ) {
			return;
		}
		$url = static function ( int $target ) use ( $perPage ): string {
			return (string) add_query_arg(
				[ 'page' => 'dfence', 'sp_dash_page' => (string) $target, 'sp_dash_per' => (string) $perPage ],
				admin_url( 'admin.php' )
			);
		};

		echo '<nav class="sp-pager" aria-label="' . esc_attr__( 'Latest events pages', 'dfence' ) . '">';
		if ( $page > 1 ) {
			echo '<a class="button" href="' . esc_url( $url( $page - 1 ) ) . '">‹ ' . esc_html__( 'Prev', 'dfence' ) . '</a> ';
		}
		$start = max( 1, $page - 2 );
		$end   = min( $pages, $page + 2 );
		if ( $start > 1 ) {
			echo '<a class="button" href="' . esc_url( $url( 1 ) ) . '">1</a> <span>…</span> ';
		}
		for ( $p = $start; $p <= $end; $p++ ) {
			if ( $p === $page ) {
				echo '<span class="button current" aria-current="page">' . esc_html( (string) $p ) . '</span> ';
			} else {
				echo '<a class="button" href="' . esc_url( $url( $p ) ) . '">' . esc_html( (string) $p ) . '</a> ';
			}
		}
		if ( $end < $pages ) {
			echo '<span>…</span> <a class="button" href="' . esc_url( $url( $pages ) ) . '">' . esc_html( (string) $pages ) . '</a> ';
		}
		if ( $page < $pages ) {
			echo '<a class="button" href="' . esc_url( $url( $page + 1 ) ) . '">' . esc_html__( 'Next', 'dfence' ) . ' ›</a>';
		}
		echo '</nav>';
	}

	/** Card wrapper used by dashboard side panels. */
	private function sideCardOpen( string $title ): void {
		echo '<section class="sp-card" style="margin-bottom:0">';
		echo '<div class="sp-card-header"><h2 class="sp-card-title">' . esc_html( $title ) . '</h2></div>';
		echo '<div class="sp-card-content">';
	}

	private function sideCardClose(): void {
		echo '</div></section>';
	}

	private function renderEventsByAction( array $counts ): void {
		$this->sideCardOpen( __( 'Events by action', 'dfence' ) );
		if ( [] === $counts ) {
			echo '<p>' . esc_html__( 'No events recorded yet.', 'dfence' ) . '</p>';
		} else {
			echo '<div class="sp-rows">';
			foreach ( $counts as $action => $n ) {
				echo '<div class="sp-row"><span class="sp-row-label"><span class="sp-action-badge sp-action-' . esc_attr( (string) $action ) . '">' . esc_html( (string) $action ) . '</span></span>';
				echo '<span class="sp-row-value">' . esc_html( number_format_i18n( (int) $n ) ) . '</span></div>';
			}
			echo '</div>';
		}
		$this->sideCardClose();
	}

	/**
	 * M8 analytics from stored events only (FR-09: derived, never
	 * invented). Retention window = edition ceiling; older data is
	 * purged by the retention cron, so these numbers are exactly
	 * "what Dfence has recorded in the retention window".
	 */
	private function renderAnalytics(): void {
		$stats = $this->events->challengeStats();

		$this->sideCardOpen( __( 'Analytics (recorded events)', 'dfence' ) );
		echo '<div class="sp-rows">';
		foreach ( [
			[ 'sp-action-challenge', __( 'Challenged', 'dfence' ), (int) ( $stats['challenged'] ?? 0 ) ],
			[ 'sp-action-block', __( 'Blocked', 'dfence' ), (int) ( $stats['blocked'] ?? 0 ) ],
			[ 'sp-action-rate_limit', __( 'Rate-limited', 'dfence' ), (int) ( $stats['rate_limited'] ?? 0 ) ],
		] as [ $cls, $label, $n ] ) {
			echo '<div class="sp-row"><span class="sp-row-label"><span class="sp-action-badge ' . esc_attr( $cls ) . '">' . esc_html( $label ) . '</span></span>';
			echo '<span class="sp-row-value">' . esc_html( number_format_i18n( $n ) ) . '</span></div>';
		}
		echo '</div>';
		$this->sideCardClose();
	}

	/** Paired ranked-list cards: top paths and top reason codes. */
	private function renderTopLists(): void {
		$topPaths   = $this->events->topPaths( 10 );
		$topReasons = $this->events->topReasons( 10 );

		$renderList = function ( string $title, array $rows, string $key ): void {
			echo '<section class="sp-card sp-col-6">';
			echo '<div class="sp-card-header"><h2 class="sp-card-title">' . esc_html( $title ) . '</h2></div>';
			echo '<div class="sp-card-content">';
			if ( [] === $rows ) {
				echo '<p>' . esc_html__( 'No data yet.', 'dfence' ) . '</p>';
			} else {
				echo '<div class="sp-rows">';
				$rank = 1;
				foreach ( $rows as $row ) {
					echo '<div class="sp-row"><span class="sp-rank">' . esc_html( (string) $rank ) . '</span>';
					echo '<span class="sp-row-label"><code>' . esc_html( (string) $row[ $key ] ) . '</code></span>';
					echo '<span class="sp-row-value">' . esc_html( number_format_i18n( (int) $row['n'] ) ) . '</span></div>';
					$rank++;
				}
				echo '</div>';
			}
			echo '</div></section>';
		};

		$renderList( __( 'Top targeted paths', 'dfence' ), $topPaths, 'path' );
		$renderList( __( 'Top reason codes', 'dfence' ), $topReasons, 'reason' );
	}

	/**
	 * Chart + aggregates table body (rendered inside the Trends card).
	 */
	private function renderTrendsBody(): void {
		$days = $this->bootstrap->aggregateRollup()->aggregateDays();
		$rows = $this->bootstrap->aggregateRepository()->recent( min( 31, $days ) );

		$this->renderChart( $rows );

		if ( [] === $rows ) {
			echo '<p>' . esc_html__( 'No aggregate days yet — the first rollup runs in the hourly cleanup.', 'dfence' ) . '</p>';
			return;
		}

		echo '<div class="sp-tblwrap sp-agg-scroll"><table class="widefat striped"><thead><tr>';
		foreach ( [ 'Day (UTC)', 'Total', 'Allowed', 'Challenged', 'Blocked', 'Rate-limited', 'Top path', 'Top reason' ] as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			echo '<tr>';
			echo '<td>' . esc_html( (string) ( $row['day'] ?? '' ) ) . '</td>';
			echo '<td>' . esc_html( (string) ( $row['total'] ?? 0 ) ) . '</td>';
			echo '<td>' . esc_html( (string) ( $row['allowed'] ?? 0 ) ) . '</td>';
			echo '<td>' . esc_html( (string) ( $row['challenged'] ?? 0 ) ) . '</td>';
			echo '<td>' . esc_html( (string) ( $row['blocked'] ?? 0 ) ) . '</td>';
			echo '<td>' . esc_html( (string) ( $row['rate_limited'] ?? 0 ) ) . '</td>';
			echo '<td><code>' . esc_html( (string) ( $row['top_path'] ?? '' ) ) . '</code></td>';
			echo '<td><code>' . esc_html( (string) ( $row['top_reason'] ?? '' ) ) . '</code></td>';
			echo '</tr>';
		}
		echo '</tbody></table></div>';
	}

	private function renderNotices(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( isset( $_GET['sp_ok'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only reflection, escaped.
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Mode updated.', 'dfence' ) . '</p></div>';
		}
		if ( isset( $_GET['sp_error'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only reflection, escaped.
			echo '<div class="notice notice-error"><p>' . esc_html( sprintf(
				/* translators: %s: error message from the mode change. */
				__( 'Could not change mode: %s', 'dfence' ),
				(string) sanitize_text_field( wp_unslash( $_GET['sp_error'] ) ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized + escaped.
			) ) . '</p></div>';
		}
	}

	/**
	 * KPI cards: today (live events) vs yesterday (aggregate row).
	 * Derived only from stored data; deltas are plain arithmetic.
	 */
	private function renderKpis(): void {
		$todayStart = gmdate( 'Y-m-d 00:00:00' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC day window.
		$nowStr     = gmdate( 'Y-m-d H:i:s' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC now.
		$yesterday  = gmdate( 'Y-m-d', time() - 86400 ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC day.
		$today      = $this->events->countsByActionBetween( $todayStart, $nowStr );
		$yAgg       = $this->bootstrap->aggregateRepository()->forDay( $yesterday );
		$yesterdayCounts = [
			'allow'                 => (int) ( $yAgg['allowed'] ?? 0 ),
			'challenge'             => (int) ( $yAgg['challenged'] ?? 0 ),
			'block'                 => (int) ( $yAgg['blocked'] ?? 0 ),
			'rate_limit'            => (int) ( $yAgg['rate_limited'] ?? 0 ),
			'temporary_restrict'    => (int) ( $yAgg['temporary_restrict'] ?? 0 ),
			'monitor'               => (int) ( $yAgg['monitored'] ?? 0 ),
		];
		$todayTotal = array_sum( $today );
		$yesterdayTotal = array_sum( $yesterdayCounts );

		$rules    = $this->bootstrap->ruleRepository()->all();
		$enabled  = count( array_filter( $rules, static fn ( $r ): bool => $r->enabled ) );
		$restrNow = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- display only.
		$activeRestrictions = $this->bootstrap->restrictionsRepository()->countActive( $restrNow );

		echo '<div class="sp-col-12 sp-kpi-grid" role="group" aria-label="' . esc_attr__( 'Key metrics', 'dfence' ) . '">';
		$defs = [
			[ __( 'Events today', 'dfence' ), $todayTotal, $yesterdayTotal, '' ],
			[ __( 'Blocked today', 'dfence' ), (int) ( $today['block'] ?? 0 ), $yesterdayCounts['block'], ' sp-kpi-block' ],
			[ __( 'Challenged today', 'dfence' ), (int) ( $today['challenge'] ?? 0 ), $yesterdayCounts['challenge'], ' sp-kpi-challenge' ],
			[ __( 'Active rules', 'dfence' ), $enabled, null, '' ],
		];
		foreach ( $defs as [ $label, $value, $yesterday, $extraClass ] ) {
			echo '<div class="sp-kpi' . esc_attr( $extraClass ) . '">';
			echo '<div class="sp-kpi-value">' . esc_html( number_format_i18n( (int) $value ) ) . '</div>';
			echo '<div class="sp-kpi-label">' . esc_html( $label ) . '</div>';
			if ( null !== $yesterday ) {
				$diff = (int) $value - (int) $yesterday;
				$cls  = $diff > 0 ? ' sp-kpi-delta-up' : ( $diff < 0 ? ' sp-kpi-delta-down' : '' );
				echo '<div class="sp-kpi-delta' . esc_attr( $cls ) . '">' . esc_html( sprintf(
					/* translators: %s: signed delta vs yesterday. */
					__( 'vs yesterday %s', 'dfence' ),
					( $diff > 0 ? '+' : '' ) . number_format_i18n( $diff )
				) ) . '</div>';
			} else {
				// Rules card carries the restrictions count as its delta line.
				echo '<div class="sp-kpi-delta">' . esc_html( sprintf(
					/* translators: %s: active temporary restrictions count. */
					__( '%s active restrictions', 'dfence' ),
					number_format_i18n( $activeRestrictions )
				) ) . '</div>';
			}
			echo '</div>';
		}
		echo '</div>';
	}

	/**
	 * Chart.js stacked bars: last 14 aggregate days + today's live
	 * partial day. Zero-filled for missing days; no data → notice only.
	 *
	 * @param array<int, array<string, mixed>> $rows Ascending aggregate rows.
	 */
	private function renderChart( array $rows ): void {
		$labels     = [];
		$allowed    = [];
		$challenged = [];
		$blocked    = [];
		$rate       = [];
		$monitored  = [];

		$nowStr     = gmdate( 'Y-m-d H:i:s' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC now.
		$todayKey   = gmdate( 'Y-m-d' ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC today.
		$byDay      = [];
		foreach ( $rows as $row ) {
			$byDay[ (string) $row['day'] ] = $row;
		}
		$todayCounts = $this->events->countsByActionBetween( $todayKey . ' 00:00:00', $nowStr );

		for ( $i = 13; $i >= 0; $i-- ) {
			$day = gmdate( 'Y-m-d', time() - ( $i * 86400 ) ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC series.
			$labels[] = $day;
			if ( $day === $todayKey ) {
				$allowed[]    = (int) ( $todayCounts['allow'] ?? 0 );
				$challenged[] = (int) ( $todayCounts['challenge'] ?? 0 );
				$blocked[]    = (int) ( $todayCounts['block'] ?? 0 );
				$rate[]       = (int) ( $todayCounts['rate_limit'] ?? 0 );
				$monitored[]  = (int) ( $todayCounts['monitor'] ?? 0 );
			} else {
				$row          = $byDay[ $day ] ?? [];
				$allowed[]    = (int) ( $row['allowed'] ?? 0 );
				$challenged[] = (int) ( $row['challenged'] ?? 0 );
				$blocked[]    = (int) ( $row['blocked'] ?? 0 );
				$rate[]       = (int) ( $row['rate_limited'] ?? 0 );
				$monitored[]  = (int) ( $row['monitored'] ?? 0 );
			}
		}

		$hasData = array_sum( $allowed ) + array_sum( $challenged ) + array_sum( $blocked ) + array_sum( $rate ) + array_sum( $monitored ) > 0;
		if ( ! $hasData ) {
			return;
		}

		$payload = wp_json_encode( [
			'labels'       => $labels,
			'allowed'      => $allowed,
			'challenged'   => $challenged,
			'blocked'      => $blocked,
			'rate_limited' => $rate,
			'monitored'    => $monitored,
		] );

		echo '<div class="sp-chart-wrap sp-chart-fill">';
		echo '<canvas id="sp-trend-chart" role="img" aria-label="' . esc_attr__( 'Daily decision volumes for the last 14 days', 'dfence' ) . '"></canvas>';
		echo '<script type="application/json" id="sp-chart-data">' . $payload . '</script>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_json_encode of int arrays/strings.
		echo '</div>';
	}

	private function renderEmergencyControls(): void {
		$control = $this->bootstrap->emergencyControl();
		$now     = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- display/strict countdown only.
		$mode    = $control->mode( $now );

		$this->sideCardOpen( __( 'Mode & recovery', 'dfence' ) );
		echo '<p style="margin-top:0"><strong>' . esc_html__( 'Current mode:', 'dfence' ) . '</strong> ';
		echo esc_html( $mode );
		if ( $control->strictActive( $now ) ) {
			echo ' (' . esc_html( sprintf(
				/* translators: %s: human-readable remaining duration. */
				__( 'strict for %s more', 'dfence' ),
				esc_html( human_time_diff( $now, $now + $control->strictRemainingSeconds( $now ) ) )
			) ) . ')';
		}
		echo '</p>';
		echo '<p class="sp-card-description">' . esc_html__( 'Safe mode disables enforcement instantly and keeps diagnostics. Strict mode enforces for a limited time, then expires automatically. wp-admin is never blocked in any mode.', 'dfence' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_emergency' );
		echo '<input type="hidden" name="action" value="dfence_emergency">';
		echo '<div class="sp-field"><label for="sp-mode">' . esc_html__( 'Set mode', 'dfence' ) . '</label>';
		echo '<select id="sp-mode" name="sp_mode">';
		foreach ( [
			EmergencyControl::MODE_SAFE        => __( 'Safe mode (enforcement off, diagnostics on)', 'dfence' ),
			EmergencyControl::MODE_MONITOR     => __( 'Monitor only (dry-run decisions)', 'dfence' ),
			EmergencyControl::MODE_ENFORCEMENT => __( 'Strict mode (enforce, time-limited)', 'dfence' ),
		] as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '">' . esc_html( $label ) . '</option>';
		}
		echo '</select></div>';
		echo '<div class="sp-field"><label for="sp-ttl">' . esc_html__( 'Strict duration (minutes, max 1440)', 'dfence' ) . '</label>';
		echo '<input id="sp-ttl" name="sp_ttl_minutes" type="number" min="1" max="1440" value="60"></div>';
		submit_button( __( 'Apply mode', 'dfence' ), 'primary', 'submit', false );
		echo '</form>';
		$this->sideCardClose();
	}

	public function handleEmergencyPost(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}
		check_admin_referer( 'dfence_emergency' );

		$mode = isset( $_POST['sp_mode'] ) ? sanitize_key( wp_unslash( $_POST['sp_mode'] ) ) : EmergencyControl::MODE_MONITOR; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitize_key + allowlist below.
		$ttlMinutes = isset( $_POST['sp_ttl_minutes'] ) ? (int) wp_unslash( $_POST['sp_ttl_minutes'] ) : 60; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast to int, clamped below.

		$control = $this->bootstrap->emergencyControl();
		$now     = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- strict TTL math.

		$result = match ( $mode ) {
			EmergencyControl::MODE_SAFE        => $control->enableSafeMode(),
			EmergencyControl::MODE_ENFORCEMENT => $control->enableStrictMode( $now, $ttlMinutes * 60 ),
			default                            => $control->enableMonitorMode(),
		};

		$redirect = admin_url( 'admin.php?page=dfence' );
		if ( ! $result['ok'] ) {
			wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_error', rawurlencode( $result['error'] ), $redirect ), 'dfence_view' ) );
			exit;
		}
		$this->bootstrap->persistEmergency( $control );
		Bootstrap::bumpPolicyVersion();
		wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_ok', '1', $redirect ), 'dfence_view' ) );
		exit;
	}
}
