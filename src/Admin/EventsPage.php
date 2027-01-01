<?php
/**
 * Event Log page (UI-UX §3, M9): server-side filtered + paged table,
 * CSV export, decision-trace detail with next actions. Filters are
 * URL params (back-button safe). All values escaped; details_json is
 * redacted by construction.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;
use Dfence\Logging\EventRepository;

final class EventsPage {

	private const PER_PAGE_OPTIONS = [ 25, 50, 100 ];

	public function __construct(
		private readonly Bootstrap $bootstrap,
		private readonly EventRepository $events,
	) {}

	/** admin-post handler for CSV export (runs before any page output). */
	public function handleExport(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions.', 'dfence' ) );
		}
		check_admin_referer( 'dfence_events_export' );
		$this->exportCsv( $this->readFilters() );
	}

	public function render(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}

		$filters = $this->readFilters();

		// NOTE (M14): there is intentionally NO ?sp_export=csv GET branch
		// here — export goes through the nonce-gated admin-post handler
		// (handleExport). A nonce-less GET export was CSRF-reachable.

		if ( isset( $_GET['event'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only detail view, escaped below.
			echo '<div class="wrap sp-admin"><div class="sp-shell">';
			( new PostureBar( $this->bootstrap ) )->render();
			echo '<main id="sp-main" class="sp-main">';
			echo '<div class="sp-page-head"><div><h1>' . esc_html__( 'Events', 'dfence' ) . '</h1>';
			echo '<p class="sp-page-sub"><a href="' . esc_url( admin_url( 'admin.php?page=dfence-events' ) ) . '">‹ ' . esc_html__( 'All events', 'dfence' ) . '</a></p></div></div>';
			echo '<div class="sp-grid"><section class="sp-card sp-col-12"><div class="sp-card-content">';
			$this->renderDetail( (int) wp_unslash( $_GET['event'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast to int.
			echo '</div></section></div>';
			echo '</main></div></div>';
			return;
		}

		echo '<div class="wrap sp-admin"><div class="sp-shell">';
		echo '<a class="skip-link screen-reader-text" href="#sp-main">' . esc_html__( 'Skip to Dfence content', 'dfence' ) . '</a>';
		( new PostureBar( $this->bootstrap ) )->render();
		echo '<main id="sp-main" class="sp-main">';
		echo '<div class="sp-page-head"><div><h1>' . esc_html__( 'Events', 'dfence' ) . '</h1></div></div>';

		echo '<div class="sp-grid">';
		echo '<section class="sp-card sp-col-12"><div class="sp-card-content">';
		$this->renderFilterForm( $filters );
		echo '</div></section>';

		$page    = isset( $_GET['sp_page'] ) ? (int) wp_unslash( $_GET['sp_page'] ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int, clamped in repository.
		$perPage = $this->perPage();
		$paged   = $this->events->paged( $filters, $page, $perPage, $this->sort(), $this->dir() );
		echo '<section class="sp-card sp-col-12"><div class="sp-card-content">';
		$this->renderTable( $paged['rows'], $filters, $paged );
		$this->renderPager( $filters, $paged );
		echo '</div></section>';
		echo '</div>'; // .sp-grid

		echo '</main></div></div>';
	}

	private function perPage(): int {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		$raw = isset( $_GET['sp_per_page'] ) ? (int) wp_unslash( $_GET['sp_per_page'] ) : 50; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- whitelisted below.
		return in_array( $raw, self::PER_PAGE_OPTIONS, true ) ? $raw : 50;
	}

	private function sort(): string {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		$raw = isset( $_GET['sp_sort'] ) ? sanitize_key( wp_unslash( $_GET['sp_sort'] ) ) : 'id'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- whitelisted in repository.
		return $raw;
	}

	private function dir(): string {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		$raw = isset( $_GET['sp_dir'] ) ? sanitize_key( wp_unslash( $_GET['sp_dir'] ) ) : 'desc'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- whitelisted in repository.
		return $raw;
	}

	/** @return array<string, mixed> */
	private function readFilters(): array {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		$get = static fn ( string $key ): string => isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- read-only filters, sanitized below + prepared SQL.
			? sanitize_text_field( wp_unslash( $_GET[ $key ] ) )
			: '';
		$filters = [];
		$action = $get( 'sp_action' );
		if ( in_array( $action, [ 'allow', 'monitor', 'challenge', 'rate_limit', 'block', 'temporary_restrict' ], true ) ) {
			$filters['action'] = $action;
		}
		$path = $get( 'sp_path' );
		if ( '' !== $path ) {
			$filters['path_contains'] = substr( $path, 0, 200 );
		}
		$source = $get( 'sp_source' );
		if ( '' !== $source ) {
			$filters['source'] = $source;
		}
		$reason = $get( 'sp_reason' );
		if ( '' !== $reason ) {
			$filters['reason_code'] = substr( $reason, 0, 64 );
		}
		$method = $get( 'sp_method' );
		if ( in_array( strtoupper( $method ), [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS' ], true ) ) {
			$filters['method'] = strtoupper( $method );
		}
		$risk = isset( $_GET['sp_risk'] ) ? (int) wp_unslash( $_GET['sp_risk'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int, prepared.
		if ( $risk > 0 ) {
			$filters['risk_min'] = min( 100, $risk );
		}
		// Date range (datetime-local → UTC bounds, today kept simple in UTC).
		$from = $get( 'sp_since' );
		if ( '' !== $from ) {
			$ts = strtotime( $from ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- stored UTC filter bounds.
			if ( false !== $ts ) {
				$filters['since'] = gmdate( 'Y-m-d H:i:s', $ts ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC bounds.
			}
		}
		$until = $get( 'sp_until' );
		if ( '' !== $until ) {
			$ts = strtotime( $until ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- stored UTC filter bounds.
			if ( false !== $ts ) {
				$filters['until'] = gmdate( 'Y-m-d H:i:s', $ts ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC bounds.
			}
		}
		// Legacy cursor support (bookmarks).
		$before = isset( $_GET['sp_before'] ) ? (int) wp_unslash( $_GET['sp_before'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int, prepared.
		if ( $before > 0 ) {
			$filters['before_id'] = $before;
		}
		return $filters;
	}

	/** @param array<string, mixed> $filters */
	private function renderFilterForm( array $filters ): void {
		$this->renderSavedViews();
		echo '<form method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '" class="sp-toolbar" style="margin-bottom:0">';
		wp_nonce_field( 'dfence_view' );
		echo '<input type="hidden" name="page" value="dfence-events">';
		echo '<input type="hidden" name="sp_page" value="1">';
		echo '<div class="sp-field"><label>' . esc_html__( 'Action', 'dfence' ) . '</label>';
		echo '<select name="sp_action"><option value="">' . esc_html__( 'All', 'dfence' ) . '</option>';
		foreach ( [ 'allow', 'monitor', 'challenge', 'rate_limit', 'block', 'temporary_restrict' ] as $a ) {
			echo '<option value="' . esc_attr( $a ) . '"' . selected( ( $filters['action'] ?? '' ), $a, false ) . '>' . esc_html( $a ) . '</option>';
		}
		echo '</select></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Path contains', 'dfence' ) . '</label>';
		echo '<input type="search" name="sp_path" value="' . esc_attr( (string) ( $filters['path_contains'] ?? '' ) ) . '"></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Reason code', 'dfence' ) . '</label>';
		echo '<input type="text" name="sp_reason" value="' . esc_attr( (string) ( $filters['reason_code'] ?? '' ) ) . '"></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Method', 'dfence' ) . '</label>';
		echo '<select name="sp_method"><option value="">' . esc_html__( 'Any', 'dfence' ) . '</option>';
		foreach ( [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS' ] as $m ) {
			echo '<option value="' . esc_attr( $m ) . '"' . selected( (string) ( $filters['method'] ?? '' ), $m, false ) . '>' . esc_html( $m ) . '</option>';
		}
		echo '</select></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Source class', 'dfence' ) . '</label>';
		echo '<input type="text" name="sp_source" value="' . esc_attr( (string) ( $filters['source'] ?? '' ) ) . '"></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Risk ≥', 'dfence' ) . '</label>';
		echo '<input type="number" name="sp_risk" min="0" max="100" value="' . esc_attr( (string) ( $filters['risk_min'] ?? 0 ) ) . '"></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'From (UTC)', 'dfence' ) . '</label>';
		echo '<input type="datetime-local" name="sp_since" value="' . esc_attr( isset( $filters['since'] ) ? str_replace( ' ', 'T', (string) $filters['since'] ) : '' ) . '"></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Until (UTC)', 'dfence' ) . '</label>';
		echo '<input type="datetime-local" name="sp_until" value="' . esc_attr( isset( $filters['until'] ) ? str_replace( ' ', 'T', (string) $filters['until'] ) : '' ) . '"></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Per page', 'dfence' ) . '</label>';
		echo '<select name="sp_per_page">';
		foreach ( self::PER_PAGE_OPTIONS as $opt ) {
			echo '<option value="' . esc_attr( (string) $opt ) . '"' . selected( $this->perPage(), $opt, false ) . '>' . esc_html( (string) $opt ) . '</option>';
		}
		echo '</select></div>';
		echo '<div style="display:flex;gap:8px;align-items:center;padding-bottom:2px">';
		echo '<button class="button button-primary" type="submit">' . esc_html__( 'Filter', 'dfence' ) . '</button>';
		echo '<a class="button" href="' . esc_url( admin_url( 'admin.php?page=dfence-events' ) ) . '">' . esc_html__( 'Clear', 'dfence' ) . '</a>';
		$exportUrl = add_query_arg(
			array_merge( [ 'action' => 'dfence_events_export', '_wpnonce' => wp_create_nonce( 'dfence_events_export' ) ], $this->filterQueryArgs( $filters ) ),
			admin_url( 'admin-post.php' )
		);
		echo '<a class="button" href="' . esc_url( $exportUrl ) . '">' . esc_html__( 'Export CSV', 'dfence' ) . '</a>';
		echo '</div>';
		echo '</form>';
	}

	/**
	 * @param array<string, mixed> $filters
	 * @return array<string, string>
	 */
	private function filterQueryArgs( array $filters ): array {
		$args = [];
		$map  = [
			'action'        => 'sp_action',
			'path_contains' => 'sp_path',
			'source'        => 'sp_source',
			'reason_code'   => 'sp_reason',
			'method'        => 'sp_method',
			'risk_min'      => 'sp_risk',
			'since'         => 'sp_since',
			'until'         => 'sp_until',
		];
		foreach ( $map as $key => $param ) {
			if ( isset( $filters[ $key ] ) && '' !== (string) $filters[ $key ] ) {
				$args[ $param ] = (string) $filters[ $key ];
			}
		}
		return $args;
	}

	/**
	 * @param array<int, array<string, mixed>> $rows
	 * @param array<string, mixed>             $filters
	 * @param array<string, mixed>             $paged
	 */
	private function renderTable( array $rows, array $filters, array $paged ): void {
		$total = (int) ( $paged['total'] ?? 0 );
		$page  = (int) ( $paged['page'] ?? 1 );
		$pages = (int) ( $paged['pages'] ?? 1 );
		$per   = (int) ( $paged['per_page'] ?? 50 );
		$from  = $total > 0 ? ( $page - 1 ) * $per + 1 : 0;
		$to    = min( $total, $page * $per );
		echo '<p>' . esc_html( sprintf(
			/* translators: 1: first row, 2: last row, 3: total matching events. */
			__( 'Showing %1$s–%2$s of %3$s events', 'dfence' ),
			number_format_i18n( $from ),
			number_format_i18n( $to ),
			number_format_i18n( $total )
		) ) . '</p>';

		if ( [] === $rows ) {
			echo '<p>' . esc_html__( 'No events match. Widen the range or clear filters.', 'dfence' ) . '</p>';
			return;
		}
		echo '<div class="sp-tblwrap"><table class="widefat striped sp-events-table"><thead><tr>';
		foreach ( [ 'Time (UTC)', 'Decision', 'Reason', 'Risk', 'Path', 'Source', 'Detail' ] as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$id = (int) ( $row['id'] ?? 0 );
			echo '<tr>';
			echo '<td>' . esc_html( (string) ( $row['event_time'] ?? '' ) ) . '</td>';
			$action = (string) ( $row['action'] ?? '' );
			echo '<td><span class="sp-action-badge sp-action-' . esc_attr( $action ) . '">' . esc_html( $action ) . '</span></td>';
			echo '<td><code>' . esc_html( (string) ( $row['reason_code'] ?? '' ) ) . '</code></td>';
			$risk = (int) ( $row['risk_score'] ?? 0 );
			echo '<td>' . esc_html( $risk . ' ' . \Dfence\Firewall\RiskScorer::band( $risk ) ) . '</td>';
			echo '<td><code>' . esc_html( (string) ( $row['request_path'] ?? '' ) ) . '</code></td>';
			echo '<td>' . esc_html( (string) ( $row['source_class'] ?? '' ) ) . '</td>';
			echo '<td><a href="' . esc_url( add_query_arg( 'event', $id, admin_url( 'admin.php?page=dfence-events' ) ) ) . '">' . esc_html__( 'Trace', 'dfence' ) . '</a></td>';
			echo '</tr>';
		}
		echo '</tbody></table></div>';
	}

	/**
	 * Windowed pager (Prev/numbers/Next) preserving filters.
	 *
	 * @param array<string, mixed> $filters
	 * @param array<string, mixed> $paged
	 */
	private function renderPager( array $filters, array $paged ): void {
		$page  = (int) ( $paged['page'] ?? 1 );
		$pages = (int) ( $paged['pages'] ?? 1 );
		if ( $pages < 2 ) {
			return;
		}
		$base = array_merge( $this->filterQueryArgs( $filters ), [
			'sp_per_page' => (string) $this->perPage(),
			'sp_sort'     => $this->sort(),
			'sp_dir'      => $this->dir(),
		] );
		$url = static function ( int $target ) use ( $base ): string {
			return (string) add_query_arg( array_merge( $base, [ 'page' => 'dfence-events', 'sp_page' => (string) $target ] ), admin_url( 'admin.php' ) );
		};

		echo '<nav class="sp-pager" aria-label="' . esc_attr__( 'Events pages', 'dfence' ) . '">';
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

	/** @param array<string, mixed> $filters */
	private function exportCsv( array $filters ): void {
		// Cap export size; paged() totals are known, so stream in chunks.
		$chunk = $this->events->paged( $filters, 1, 200 );
		$rows  = $chunk['rows'];
		// Fetch up to 5,000 rows across pages.
		$pages = min( 25, (int) $chunk['pages'] );
		for ( $p = 2; $p <= $pages; $p++ ) {
			$next  = $this->events->paged( $filters, $p, 200 );
			$rows  = array_merge( $rows, $next['rows'] );
		}

		$storeRaw = $this->bootstrap->eventLogger()->storesRawIp();
		header( 'Content-Type: text/csv; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="dfence-events.csv"' );
		header( 'Cache-Control: no-store' );

		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- CSV stream to browser.
		if ( false === $out ) {
			return;
		}
		$header = [ 'time_utc', 'action', 'reason_code', 'risk_score', 'method', 'path', 'source_class', 'user_agent_class', 'rule_ids' ];
		if ( $storeRaw ) {
			$header[] = 'client_ip';
		}
		fputcsv( $out, $header, ',', '"', '\\' );
		foreach ( $rows as $row ) {
			$details = json_decode( (string) ( $row['details_json'] ?? '' ), true );
			$cells   = [
				(string) ( $row['event_time'] ?? '' ),
				(string) ( $row['action'] ?? '' ),
				(string) ( $row['reason_code'] ?? '' ),
				(string) ( $row['risk_score'] ?? '' ),
				(string) ( $row['method'] ?? '' ),
				(string) ( $row['request_path'] ?? '' ),
				(string) ( $row['source_class'] ?? '' ),
				(string) ( $row['user_agent_class'] ?? '' ),
				(string) ( $row['rule_ids'] ?? '' ),
			];
			if ( $storeRaw ) {
				$cells[] = is_array( $details ) ? (string) ( $details['client_ip'] ?? '' ) : '';
			}
			// Neutralize spreadsheet formula injection.
			$cells = array_map(
				static fn ( string $c ): string => ( '' !== $c && in_array( $c[0], [ '=', '+', '-', '@' ], true ) ) ? "'" . $c : $c,
				$cells
			);
			fputcsv( $out, $cells, ',', '"', '\\' );
		}
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- CSV stream to browser, not filesystem storage.
		exit;
	}

	/**
	 * Saved views (FREEMIUM §3.5): preset filter links. Deliberately
	 * stateless (no per-user storage) — the URL is the saved view.
	 */
	private function renderSavedViews(): void {
		$views = [
			__( 'Blocked only', 'dfence' )       => [ 'sp_action' => 'block' ],
			__( 'Challenges', 'dfence' )         => [ 'sp_action' => 'challenge' ],
			__( 'Rate limited', 'dfence' )       => [ 'sp_action' => 'rate_limit' ],
			__( 'High risk (≥75)', 'dfence' )    => [ 'sp_risk' => '75' ],
			__( 'Login attacks', 'dfence' )      => [ 'sp_path' => '/wp-login.php' ],
			__( 'Direct campaign', 'dfence' )    => [ 'sp_source' => 'direct_or_missing', 'sp_path' => '/special-page/' ],
			__( 'XML-RPC probes', 'dfence' )     => [ 'sp_path' => 'xmlrpc.php' ],
		];
		echo '<p class="sp-views"><strong>' . esc_html__( 'Saved views:', 'dfence' ) . '</strong> ';
		foreach ( $views as $label => $args ) {
			$url = add_query_arg( $args, admin_url( 'admin.php?page=dfence-events' ) );
			echo '<a class="button button-small" href="' . esc_url( $url ) . '">' . esc_html( $label ) . '</a> ';
		}
		echo '</p>';
	}

	private function renderDetail( int $id ): void {
		if ( $id <= 0 ) {
			echo '<p>' . esc_html__( 'Invalid event.', 'dfence' ) . '</p>';
			return;
		}
		$rows = $this->events->filtered( [ 'before_id' => $id + 1, 'limit' => 1 ] );
		$row  = $rows[0] ?? null;
		if ( null === $row || (int) ( $row['id'] ?? 0 ) !== $id ) {
			echo '<p>' . esc_html__( 'Event not found (it may have aged out of retention).', 'dfence' ) . '</p>';
			echo '<p><a class="button" href="' . esc_url( admin_url( 'admin.php?page=dfence-events' ) ) . '">' . esc_html__( 'Back to events', 'dfence' ) . '</a></p>';
			return;
		}
		$details = json_decode( (string) ( $row['details_json'] ?? '' ), true );
		echo '<h2>' . esc_html__( 'Decision trace', 'dfence' ) . '</h2>';
		echo '<p>';
		echo '<a class="button" href="' . esc_url( admin_url( 'admin.php?page=dfence-events' ) ) . '">' . esc_html__( '‹ Back to events', 'dfence' ) . '</a> ';
		echo '<a class="button" href="' . esc_url( add_query_arg( 'event', $id - 1, admin_url( 'admin.php?page=dfence-events' ) ) ) . '">' . esc_html__( 'Newer', 'dfence' ) . '</a> ';
		echo '<a class="button" href="' . esc_url( add_query_arg( 'event', $id + 1, admin_url( 'admin.php?page=dfence-events' ) ) ) . '">' . esc_html__( 'Older', 'dfence' ) . ' ›</a>';
		echo '</p>';

		// Next actions from a trace.
		$clientIp = is_array( $details ) ? (string) ( $details['client_ip'] ?? '' ) : '';
		echo '<p>';
		if ( '' !== $clientIp ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline" onsubmit="return confirm(' . esc_js( __( 'Restrict this client for 24 hours?', 'dfence' ) ) . ')">';
			wp_nonce_field( 'dfence_ips' );
			echo '<input type="hidden" name="action" value="dfence_ip_add">';
			echo '<input type="hidden" name="sp_ip_subject" value="' . esc_attr( $clientIp ) . '">';
			echo '<input type="hidden" name="sp_ip_hours" value="24">';
			echo '<input type="hidden" name="sp_ip_reason" value="from-event">';
			echo '<button class="button" type="submit">' . esc_html__( 'Restrict this client (24h)', 'dfence' ) . '</button>';
			echo '</form> ';
		} else {
			echo '<span>' . esc_html__( 'Raw IP is not stored for this event (hashed by default); you can restrict by CIDR or source class from the IP management screen instead.', 'dfence' ) . '</span> ';
		}
		$sample = [
			'path'         => (string) ( $row['request_path'] ?? '/' ),
			'method'       => (string) ( $row['method'] ?? 'GET' ),
			'query'        => [],
			'source_class' => (string) ( $row['source_class'] ?? 'direct_or_missing' ),
			'client_ip'    => '' !== $clientIp ? $clientIp : '127.0.0.1',
		];
		$ruleUrl = add_query_arg(
			[
				'sp_from_event' => rawurlencode( (string) json_encode( $sample ) ),
			],
			admin_url( 'admin.php?page=dfence-rules' )
		);
		echo '<a class="button" href="' . esc_url( $ruleUrl ) . '">' . esc_html__( 'Create rule from this event', 'dfence' ) . '</a>';
		echo '</p>';

		echo '<dl class="sp-trace">';
		foreach ( [
			__( 'Request ID', 'dfence' )              => (string) ( $row['request_id'] ?? '' ),
			__( 'Time (UTC)', 'dfence' )              => (string) ( $row['event_time'] ?? '' ),
			__( 'Action', 'dfence' )                  => (string) ( $row['action'] ?? '' ),
			__( 'Reason', 'dfence' )                  => (string) ( $row['reason_code'] ?? '' ),
			__( 'Risk score', 'dfence' )              => (string) ( $row['risk_score'] ?? '' ),
			__( 'Method + path', 'dfence' )           => (string) ( $row['method'] ?? '' ) . ' ' . (string) ( $row['request_path'] ?? '' ),
			__( 'Source class', 'dfence' )            => (string) ( $row['source_class'] ?? '' ),
			__( 'User agent class', 'dfence' )        => (string) ( $row['user_agent_class'] ?? '' ),
			__( 'Matched rules', 'dfence' )           => (string) ( $row['rule_ids'] ?? '' ),
			__( 'Processing (µs)', 'dfence' )         => (string) ( $row['processing_us'] ?? '' ),
		] as $dt => $dd ) {
			echo '<dt>' . esc_html( $dt ) . '</dt><dd>' . esc_html( '' === $dd ? '—' : $dd ) . '</dd>';
		}
		echo '</dl>';
		if ( is_array( $details ) ) {
			echo '<h3>' . esc_html__( 'Stored details (redacted by construction)', 'dfence' ) . '</h3>';
			echo '<pre class="sp-example">' . esc_html( (string) json_encode( $details, JSON_PRETTY_PRINT ) ) . '</pre>';
		}
	}
}
