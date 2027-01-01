<?php
/**
 * IP / Client management page (UI-UX §6, M9).
 * Paged restrictions table (hashed subjects) + add/revoke/extend/bulk.
 * Allowlist honesty copy is mandatory on every allow surface.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;
use Dfence\Logging\RestrictionRepository;

final class IpsPage {

	public function __construct(
		private readonly Bootstrap $bootstrap,
		private readonly RestrictionRepository $restrictions,
	) {}

	public function register(): void {
		add_action( 'admin_post_dfence_ip_add', [ $this, 'handleAdd' ] );
		add_action( 'admin_post_dfence_ip_delete', [ $this, 'handleDelete' ] );
		add_action( 'admin_post_dfence_ip_extend', [ $this, 'handleExtend' ] );
		add_action( 'admin_post_dfence_ip_bulk', [ $this, 'handleBulk' ] );
	}

	public function render(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}
		$now  = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- display only.

		$type = isset( $_GET['sp_type'] ) ? sanitize_key( wp_unslash( $_GET['sp_type'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- whitelisted below.
		$type = in_array( $type, RestrictionRepository::TYPES, true ) ? $type : null;
		$page = isset( $_GET['sp_page'] ) ? (int) wp_unslash( $_GET['sp_page'] ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int.
		$per  = isset( $_GET['sp_per_page'] ) ? (int) wp_unslash( $_GET['sp_per_page'] ) : 25; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- whitelisted below.
		$per  = in_array( $per, [ 25, 50, 100 ], true ) ? $per : 25;

		$paged = $this->restrictions->paged( $now, $type, $page, $per );
		$rows  = $paged['rows'];
		$total = (int) $paged['total'];

		echo '<div class="wrap sp-admin"><div class="sp-shell">';
		echo '<a class="skip-link screen-reader-text" href="#sp-main">' . esc_html__( 'Skip to Dfence content', 'dfence' ) . '</a>';
		( new PostureBar( $this->bootstrap ) )->render();
		echo '<main id="sp-main" class="sp-main">';
		echo '<div class="sp-page-head"><div><h1>' . esc_html__( 'IP Management', 'dfence' ) . '</h1>';
		echo '<p class="sp-page-sub">' . esc_html__( 'Temporary restrictions and manual client policies. Subjects are stored hashed — raw IPs are never kept by default. CIDR entries are enforced as ranges. An allow entry skips rate limiting and automatic risk challenges only; rules, explicit restrictions, login, authorization, and critical attack checks still apply.', 'dfence' ) . '</p></div></div>';
		$this->renderNotices();

		$restricts = $this->restrictions->countActive( $now, 'ip' ) + $this->restrictions->countActive( $now, 'cidr' );
		$allows    = $this->restrictions->countActive( $now, 'allow' );
		echo '<div class="sp-grid">';
		echo '<section class="sp-card sp-col-12"><div class="sp-card-content">';
		echo '<p style="margin-top:0">' . esc_html( sprintf(
			/* translators: 1: active restrictions, 2: active allows. */
			__( 'Active restrictions: %1$s · Active allows: %2$s', 'dfence' ),
			number_format_i18n( $restricts ),
			number_format_i18n( $allows )
		) ) . '</p>';

		// Type filter.
		echo '<form method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '" class="sp-filters">';
		wp_nonce_field( 'dfence_view' );
		echo '<input type="hidden" name="page" value="dfence-ips">';
		echo '<input type="hidden" name="sp_page" value="1">';
		echo '<label>' . esc_html__( 'Type', 'dfence' ) . ' ';
		echo '<select name="sp_type"><option value="">' . esc_html__( 'All', 'dfence' ) . '</option>';
		foreach ( RestrictionRepository::TYPES as $t ) {
			echo '<option value="' . esc_attr( $t ) . '"' . selected( $type, $t, false ) . '>' . esc_html( $t ) . '</option>';
		}
		echo '</select></label> ';
		echo '<label>' . esc_html__( 'Per page', 'dfence' ) . ' ';
		echo '<select name="sp_per_page">';
		foreach ( [ 25, 50, 100 ] as $opt ) {
			echo '<option value="' . esc_attr( (string) $opt ) . '"' . selected( $per, $opt, false ) . '>' . esc_html( (string) $opt ) . '</option>';
		}
		echo '</select></label> ';
		echo '<button class="button" type="submit">' . esc_html__( 'Filter', 'dfence' ) . '</button>';
		echo '</form>';

		if ( [] === $rows ) {
			echo '<p>' . esc_html__( 'No active restrictions match.', 'dfence' ) . '</p>';
		} else {
			$pages = (int) $paged['pages'];
			$pg    = (int) $paged['page'];
			$from  = ( $pg - 1 ) * $per + 1;
			$to    = min( $total, $pg * $per );
			echo '<p>' . esc_html( sprintf(
				/* translators: 1: first row, 2: last row, 3: total. */
				__( 'Showing %1$s–%2$s of %3$s entries', 'dfence' ),
				number_format_i18n( $from ),
				number_format_i18n( $to ),
				number_format_i18n( $total )
			) ) . '</p>';

			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="sp-ip-bulk-form">';
			wp_nonce_field( 'dfence_ips' );
			echo '<input type="hidden" name="action" value="dfence_ip_bulk">';
			echo '<p><button class="button" type="submit" onclick="return confirm(' . esc_js( __( 'Revoke selected entries?', 'dfence' ) ) . ')">' . esc_html__( 'Revoke selected', 'dfence' ) . '</button></p>';

			echo '<table class="widefat striped"><thead><tr>';
			echo '<th scope="col"><span class="sp-sr-only">' . esc_html__( 'Select', 'dfence' ) . '</span></th>';
			foreach ( [ 'Subject hash', 'Type', 'Network', 'Reason', 'Created by', 'Expires (UTC)', 'Action' ] as $h ) {
				echo '<th scope="col">' . esc_html( $h ) . '</th>';
			}
			echo '</tr></thead><tbody>';
			foreach ( $rows as $row ) {
				$creator = (int) ( $row['created_by'] ?? 0 );
				$creatorLabel = $creator > 0 && function_exists( 'get_userdata' ) && get_userdata( $creator )
					? (string) get_userdata( $creator )->display_name
					: ( $creator > 0 ? (string) $creator : '—' );
				$network = '';
				if ( ! empty( $row['cidr_network'] ) ) {
					$network = (string) $row['cidr_network'] . '/' . (string) ( $row['cidr_bits'] ?? '' );
				}
				echo '<tr>';
				echo '<td><input type="checkbox" name="sp_bulk[]" value="' . esc_attr( (string) ( $row['id'] ?? '' ) ) . '" form="sp-ip-bulk-form"></td>';
				echo '<td><code title="' . esc_attr( (string) ( $row['subject_hash'] ?? '' ) ) . '">' . esc_html( substr( (string) ( $row['subject_hash'] ?? '' ), 0, 16 ) . '…' ) . '</code></td>';
				echo '<td>' . esc_html( (string) ( $row['subject_type'] ?? '' ) ) . '</td>';
				echo '<td><code>' . esc_html( $network ) . '</code></td>';
				echo '<td>' . esc_html( (string) ( $row['reason_code'] ?? '' ) ) . '</td>';
				echo '<td>' . esc_html( $creatorLabel ) . '</td>';
				echo '<td>' . esc_html( null !== ( $row['expires_at'] ?? null ) ? (string) $row['expires_at'] : __( 'Permanent', 'dfence' ) ) . '</td>';
				echo '<td>';
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline" onsubmit="return confirm(' . esc_js( __( 'Revoke this entry?', 'dfence' ) ) . ')">';
				wp_nonce_field( 'dfence_ips' );
				echo '<input type="hidden" name="action" value="dfence_ip_delete">';
				echo '<input type="hidden" name="sp_restriction_id" value="' . esc_attr( (string) ( $row['id'] ?? '' ) ) . '">';
				echo '<button class="button" type="submit">' . esc_html__( 'Revoke', 'dfence' ) . '</button>';
				echo '</form> ';
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline">';
				wp_nonce_field( 'dfence_ips' );
				echo '<input type="hidden" name="action" value="dfence_ip_extend">';
				echo '<input type="hidden" name="sp_restriction_id" value="' . esc_attr( (string) ( $row['id'] ?? '' ) ) . '">';
				echo '<button class="button" type="submit">' . esc_html__( '+24h', 'dfence' ) . '</button>';
				echo '</form>';
				echo '</td>';
				echo '</tr>';
			}
			echo '</tbody></table></form>';

			// Pager.
			if ( $pages > 1 ) {
				$base = [ 'page' => 'dfence-ips', 'sp_type' => (string) ( $type ?? '' ), 'sp_per_page' => (string) $per ];
				$url  = static fn ( int $target ): string => (string) add_query_arg( array_merge( $base, [ 'sp_page' => (string) $target ] ), admin_url( 'admin.php' ) );
				echo '<nav class="sp-pager" aria-label="' . esc_attr__( 'IP entries pages', 'dfence' ) . '">';
				if ( $pg > 1 ) {
					echo '<a class="button" href="' . esc_url( $url( $pg - 1 ) ) . '">‹ ' . esc_html__( 'Prev', 'dfence' ) . '</a> ';
				}
				$start = max( 1, $pg - 2 );
				$end   = min( $pages, $pg + 2 );
				if ( $start > 1 ) {
					echo '<a class="button" href="' . esc_url( $url( 1 ) ) . '">1</a> <span>…</span> ';
				}
				for ( $p = $start; $p <= $end; $p++ ) {
					if ( $p === $pg ) {
						echo '<span class="button current" aria-current="page">' . esc_html( (string) $p ) . '</span> ';
					} else {
						echo '<a class="button" href="' . esc_url( $url( $p ) ) . '">' . esc_html( (string) $p ) . '</a> ';
					}
				}
				if ( $end < $pages ) {
					echo '<span>…</span> <a class="button" href="' . esc_url( $url( $pages ) ) . '">' . esc_html( (string) $pages ) . '</a> ';
				}
				if ( $pg < $pages ) {
					echo '<a class="button" href="' . esc_url( $url( $pg + 1 ) ) . '">' . esc_html__( 'Next', 'dfence' ) . ' ›</a>';
				}
				echo '</nav>';
			}
		}
		echo '</div></section>';

		echo '<section class="sp-card sp-col-6">';
		echo '<div class="sp-card-header"><h2 class="sp-card-title">' . esc_html__( 'Add client policy', 'dfence' ) . '</h2></div>';
		echo '<div class="sp-card-content">';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_ips' );
		echo '<input type="hidden" name="action" value="dfence_ip_add">';
		echo '<div class="sp-field"><label for="sp-ip-mode">' . esc_html__( 'Policy', 'dfence' ) . '</label>';
		echo '<select id="sp-ip-mode" name="sp_ip_mode">';
		echo '<option value="restrict">' . esc_html__( 'Restrict (temporary block)', 'dfence' ) . '</option>';
		echo '<option value="allow">' . esc_html__( 'Allow (skip nuisance controls only)', 'dfence' ) . '</option>';
		echo '</select></div>';
		echo '<div class="sp-field"><label for="sp-ip-subject">' . esc_html__( 'IP or CIDR', 'dfence' ) . '</label>';
		echo '<input id="sp-ip-subject" name="sp_ip_subject" type="text" required placeholder="203.0.113.10 or 203.0.113.0/24"></div>';
		echo '<div class="sp-field"><label for="sp-ip-hours">' . esc_html__( 'Duration (hours, 0 = permanent)', 'dfence' ) . '</label>';
		echo '<input id="sp-ip-hours" name="sp_ip_hours" type="number" min="0" max="8760" value="24"></div>';
		echo '<div class="sp-field"><label for="sp-ip-reason">' . esc_html__( 'Reason', 'dfence' ) . '</label>';
		echo '<input id="sp-ip-reason" name="sp_ip_reason" type="text" maxlength="64" placeholder="brute force"></div>';
		submit_button( __( 'Add policy', 'dfence' ) );
		echo '</form>';
		echo '</div></section>';

		echo '</div>'; // .sp-grid
		echo '</main></div></div>';
	}

	private function renderNotices(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( isset( $_GET['sp_ok'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only reflection, allowlisted.
			$ok       = sanitize_key( wp_unslash( $_GET['sp_ok'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
			$messages = [
				'ip_added'   => __( 'Policy added.', 'dfence' ),
				'ip_revoked' => __( 'Entry revoked.', 'dfence' ),
				'ip_extended' => __( 'Entry extended by 24 hours.', 'dfence' ),
				'ip_bulk'    => __( 'Selected entries revoked.', 'dfence' ),
			];
			if ( isset( $messages[ $ok ] ) ) {
				echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $messages[ $ok ] ) . '</p></div>';
			}
		}
		if ( isset( $_GET['sp_error'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compare only.
			echo '<div class="notice notice-error"><p>' . esc_html__( 'Invalid IP or CIDR. Check the value and try again.', 'dfence' ) . '</p></div>';
		}
	}

	public function handleAdd(): void {
		$this->guard();
		check_admin_referer( 'dfence_ips' );
		$subject = isset( $_POST['sp_ip_subject'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_ip_subject'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- IP/CIDR validated below.
		$hours   = isset( $_POST['sp_ip_hours'] ) ? (int) wp_unslash( $_POST['sp_ip_hours'] ) : 24; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast + clamped.
		$reason  = isset( $_POST['sp_ip_reason'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_ip_reason'] ) ) : 'manual'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- length-capped in repository.

		if ( ! self::validSubject( $subject ) ) {
			wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_error', 'invalid_ip', admin_url( 'admin.php?page=dfence-ips' ) ), 'dfence_view' ) );
			exit;
		}
		$now      = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- restriction window math.
		$hours    = max( 0, min( 8760, $hours ) );
		$mode     = isset( $_POST['sp_ip_mode'] ) ? sanitize_key( wp_unslash( $_POST['sp_ip_mode'] ) ) : 'restrict'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
		$type     = 'allow' === $mode ? 'allow' : ( str_contains( $subject, '/' ) ? 'cidr' : 'ip' );
		$expires  = 0 === $hours ? null : $now + ( $hours * 3600 );
		$userId   = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;

		$this->restrictions->add( $subject, $type, '' !== $reason ? $reason : 'manual', $expires, $userId, $now );
		wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_ok', 'ip_added', admin_url( 'admin.php?page=dfence-ips' ) ), 'dfence_view' ) );
		exit;
	}

	public function handleDelete(): void {
		$this->guard();
		check_admin_referer( 'dfence_ips' );
		$id = isset( $_POST['sp_restriction_id'] ) ? (int) wp_unslash( $_POST['sp_restriction_id'] ) : 0; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int, prepared.
		if ( $id > 0 ) {
			$this->restrictions->delete( $id );
		}
		wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_ok', 'ip_revoked', admin_url( 'admin.php?page=dfence-ips' ) ), 'dfence_view' ) );
		exit;
	}

	public function handleExtend(): void {
		$this->guard();
		check_admin_referer( 'dfence_ips' );
		$id = isset( $_POST['sp_restriction_id'] ) ? (int) wp_unslash( $_POST['sp_restriction_id'] ) : 0; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int, prepared.
		$now = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- extension window math.
		if ( $id > 0 ) {
			$this->restrictions->extend( $id, $now + 86400 );
		}
		wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_ok', 'ip_extended', admin_url( 'admin.php?page=dfence-ips' ) ), 'dfence_view' ) );
		exit;
	}

	public function handleBulk(): void {
		$this->guard();
		check_admin_referer( 'dfence_ips' );
		$bulk = isset( $_POST['sp_bulk'] ) && is_array( $_POST['sp_bulk'] ) ? wp_unslash( $_POST['sp_bulk'] ) : []; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int per item.
		foreach ( $bulk as $candidate ) {
			$id = (int) $candidate;
			if ( $id > 0 ) {
				$this->restrictions->delete( $id );
			}
		}
		wp_safe_redirect( wp_nonce_url( add_query_arg( 'sp_ok', 'ip_bulk', admin_url( 'admin.php?page=dfence-ips' ) ), 'dfence_view' ) );
		exit;
	}

	private function guard(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}
		check_admin_referer( 'dfence_ips' );
	}

	public static function validSubject( string $subject ): bool {
		$subject = trim( $subject );
		if ( str_contains( $subject, '/' ) ) {
			[ $ip ] = explode( '/', $subject, 2 );
			return false !== filter_var( $ip, FILTER_VALIDATE_IP );
		}
		return false !== filter_var( $subject, FILTER_VALIDATE_IP );
	}
}
