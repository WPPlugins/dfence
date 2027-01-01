<?php
/**
 * Smart Rules admin page (M7): rule table with match stats, builder
 * (structured JSON textarea — honest v1; visual builder is M7.1),
 * simulation panel wired to the real PolicyEngine, import/export.
 * All output escaped; log/rule values are untrusted text.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;
use Dfence\Rules\RuleRepository;
use Dfence\Rules\RuleTemplates;
use Dfence\Rules\StoredRule;

final class RulesPage {

	public function __construct(
		private readonly Bootstrap $bootstrap,
		private readonly RuleRepository $rules,
	) {}

	// Registration lives in AdminShell (submenu since M9).

	public function render(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}

		$total = $this->rules->count();

		echo '<div class="wrap sp-admin"><div class="sp-shell">';
		echo '<a class="skip-link screen-reader-text" href="#sp-main">' . esc_html__( 'Skip to Dfence content', 'dfence' ) . '</a>';
		( new PostureBar( $this->bootstrap ) )->render();
		echo '<main id="sp-main" class="sp-main">';
		echo '<div class="sp-page-head"><div>';
		echo '<h1>' . esc_html__( 'Smart Rules', 'dfence' ) . '</h1>';
		echo '<p class="sp-page-sub">' . esc_html( sprintf(
			/* translators: %s: stored rule count. */
			__( 'Rules stored: %s. New rules start disabled and in dry-run. Simulation never sends a real request.', 'dfence' ),
			esc_html( number_format_i18n( $total ) )
		) ) . '</p>';
		echo '</div></div>';
		$this->renderNotices();

		echo '<div class="sp-grid">';

		$edit = $this->editingRule();
		if ( null !== $edit ) {
			echo '<section class="sp-card sp-col-12"><div class="sp-card-content">';
			$this->renderEdit( $edit );
			echo '</div></section>';
		}

		echo '<section class="sp-card sp-col-12"><div class="sp-card-content">';
		$this->renderTable();
		echo '</div></section>';

		echo '<section class="sp-card sp-col-8"><div class="sp-card-content">';
		$this->renderBuilder();
		echo '</div></section>';

		echo '<section class="sp-card sp-col-4 sp-self-start"><div class="sp-card-content">';
		$this->renderSimulation();
		echo '</div></section>';

		echo '<section class="sp-card sp-col-12"><div class="sp-card-content">';
		$this->renderImportExport();
		echo '</div></section>';

		echo '</div>'; // .sp-grid
		echo '</main></div></div>';
	}

	private function editingRule(): ?StoredRule {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( ! isset( $_GET['sp_edit'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only edit lookup.
			return null;
		}
		$uuid = sanitize_text_field( wp_unslash( $_GET['sp_edit'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- regex-validated.
		if ( 1 !== preg_match( '/^[0-9a-f-]{36}$/i', $uuid ) ) {
			return null;
		}
		return $this->rules->find( $uuid );
	}

	/** Paged query params for the rules table. @return array{filters: array<string, mixed>, sort: string, dir: string, page: int, per_page: int} */
	private function tableParams(): array {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		$get = static fn ( string $key ): string => isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- read-only table params, whitelisted below.
			? sanitize_text_field( wp_unslash( $_GET[ $key ] ) )
			: '';
		$filters = [];
		$action  = $get( 'sp_f_action' );
		if ( in_array( $action, \Dfence\Rules\RuleSchema::ACTIONS, true ) ) {
			$filters['action'] = $action;
		}
		$enabled = $get( 'sp_f_enabled' );
		if ( '1' === $enabled || '0' === $enabled ) {
			$filters['enabled'] = '1' === $enabled;
		}
		$dry = $get( 'sp_f_dry' );
		if ( '1' === $dry || '0' === $dry ) {
			$filters['dry_run'] = '1' === $dry;
		}
		$search = $get( 'sp_search' );
		if ( '' !== $search ) {
			$filters['search'] = substr( $search, 0, 100 );
		}
		$sort  = in_array( $get( 'sp_sort' ), [ 'priority', 'name', 'match_count', 'last_matched_at', 'created_at' ], true ) ? $get( 'sp_sort' ) : 'priority';
		$dir   = 'desc' === strtolower( $get( 'sp_dir' ) ) ? 'DESC' : 'ASC';
		$page  = isset( $_GET['sp_page'] ) ? (int) wp_unslash( $_GET['sp_page'] ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast int.
		$per   = isset( $_GET['sp_per_page'] ) ? (int) wp_unslash( $_GET['sp_per_page'] ) : 25; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- whitelisted below.
		$per   = in_array( $per, [ 25, 50, 100 ], true ) ? $per : 25;
		return [ 'filters' => $filters, 'sort' => $sort, 'dir' => $dir, 'page' => $page, 'per_page' => $per ];
	}

	private function renderTable(): void {
		$params = $this->tableParams();
		$paged  = $this->rules->paged( $params['filters'], $params['sort'], $params['dir'], $params['page'], $params['per_page'] );
		$rules  = $paged['rows'];
		$total  = (int) $paged['total'];
		$page   = (int) $paged['page'];
		$pages  = (int) $paged['pages'];
		$per    = (int) $paged['per_page'];

		echo '<h3 style="margin-top:0">' . esc_html__( 'Rules', 'dfence' ) . '</h3>';
		$this->renderRuleFilters( $params );
		if ( [] === $rules ) {
			echo '<p>' . esc_html__( 'No rules match. Add your first rule below — it starts disabled and in dry-run so you can simulate before anything enforces.', 'dfence' ) . '</p>';
			return;
		}
		$from = $total > 0 ? ( $page - 1 ) * $per + 1 : 0;
		$to   = min( $total, $page * $per );
		echo '<p>' . esc_html( sprintf(
			/* translators: 1: first row, 2: last row, 3: total matching rules. */
			__( 'Showing %1$s–%2$s of %3$s rules', 'dfence' ),
			number_format_i18n( $from ),
			number_format_i18n( $to ),
			number_format_i18n( $total )
		) ) . '</p>';

		// This form is deliberately closed immediately below, before the
		// table: the per-row action forms rendered inside the table
		// (rowButton()) cannot nest inside it (nested <form> elements are
		// invalid HTML and browsers resolve a clicked button's submission
		// unpredictably — confirmed live: clicking the bulk "Apply"
		// button silently fired a row's own toggle action instead of the
		// selected bulk op). The bulk checkboxes stay associated via the
		// HTML5 form="sp-bulk-form" attribute (already used below) even
		// though they live outside this form's closing tag.
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="sp-bulk-form">';
		wp_nonce_field( 'dfence_rules' );
		echo '<input type="hidden" name="action" value="dfence_rules">';
		echo '<input type="hidden" name="sp_rules_action" value="bulk">';
		echo '<p><label>' . esc_html__( 'With selected:', 'dfence' ) . ' ';
		echo '<select name="sp_bulk_op" form="sp-bulk-form">';
		foreach ( [
			'enable'  => __( 'Enable', 'dfence' ),
			'disable' => __( 'Disable', 'dfence' ),
			'dry_on'  => __( 'Dry-run ON', 'dfence' ),
			'dry_off' => __( 'Dry-run OFF', 'dfence' ),
			'delete'  => __( 'Delete', 'dfence' ),
		] as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '">' . esc_html( $label ) . '</option>';
		}
		echo '</select></label> ';
		echo '<button class="button" type="submit" form="sp-bulk-form" onclick="return confirm(' . esc_js( __( 'Apply to selected rules?', 'dfence' ) ) . ')">' . esc_html__( 'Apply', 'dfence' ) . '</button></p>';
		echo '</form>';

		$sortUrl = function ( string $key ) use ( $params ): string {
			$dir = ( $params['sort'] === $key && 'ASC' === $params['dir'] ) ? 'DESC' : 'ASC';
			return (string) add_query_arg(
				array_merge(
					[ 'page' => 'dfence-rules', 'sp_sort' => $key, 'sp_dir' => strtolower( $dir ), 'sp_page' => '1' ],
					$this->filterArgs( $params['filters'] )
				),
				admin_url( 'admin.php' )
			);
		};
		$arrow = static fn ( string $key ): string => $params['sort'] === $key ? ( 'ASC' === $params['dir'] ? ' ↑' : ' ↓' ) : '';

		echo '<div class="sp-tblwrap"><table class="widefat striped sp-rules-table"><thead><tr>';
		echo '<th scope="col"><span class="sp-sr-only">' . esc_html__( 'Select', 'dfence' ) . '</span></th>';
		echo '<th scope="col" class="sp-sortable"><a href="' . esc_url( $sortUrl( 'name' ) ) . '">' . esc_html__( 'Name', 'dfence' ) . esc_html( $arrow( 'name' ) ) . '</a></th>';
		echo '<th scope="col" class="sp-sortable"><a href="' . esc_url( $sortUrl( 'priority' ) ) . '">' . esc_html__( 'Priority', 'dfence' ) . esc_html( $arrow( 'priority' ) ) . '</a></th>';
		foreach ( [ 'Action', 'Conditions', 'Enabled', 'Dry-run' ] as $h ) {
			echo '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		echo '<th scope="col" class="sp-sortable"><a href="' . esc_url( $sortUrl( 'match_count' ) ) . '">' . esc_html__( 'Matches', 'dfence' ) . esc_html( $arrow( 'match_count' ) ) . '</a></th>';
		echo '<th scope="col" class="sp-sortable"><a href="' . esc_url( $sortUrl( 'last_matched_at' ) ) . '">' . esc_html__( 'Last matched (UTC)', 'dfence' ) . esc_html( $arrow( 'last_matched_at' ) ) . '</a></th>';
		echo '<th scope="col">' . esc_html__( 'Actions', 'dfence' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rules as $rule ) {
			echo '<tr>';
			echo '<td><input type="checkbox" name="sp_bulk[]" value="' . esc_attr( $rule->uuid ) . '" form="sp-bulk-form"></td>';
			echo '<td><strong>' . esc_html( $rule->name ) . '</strong>';
			if ( ! empty( $rule->meta['requires_pro'] ) ) {
				echo ' <span class="sp-badge sp-badge-pro">' . esc_html__( 'Edition-restricted condition', 'dfence' ) . '</span>';
			}
			echo '<br><code>' . esc_html( $rule->uuid ) . '</code></td>';
			echo '<td>' . esc_html( (string) $rule->priority ) . '</td>';
			echo '<td><span class="sp-action-badge sp-action-' . esc_attr( $rule->action ) . '">' . esc_html( $rule->action ) . '</span></td>';
			echo '<td>' . esc_html( $this->conditionsSummary( $rule ) ) . '</td>';
			echo '<td>' . esc_html( $rule->enabled ? __( 'Yes', 'dfence' ) : __( 'No', 'dfence' ) ) . '</td>';
			echo '<td>' . esc_html( $rule->dryRun ? __( 'Yes', 'dfence' ) : __( 'No', 'dfence' ) ) . '</td>';
			echo '<td>' . esc_html( number_format_i18n( $rule->matchCount ) ) . '</td>';
			echo '<td>' . esc_html( null !== $rule->lastMatchedAt ? gmdate( 'Y-m-d H:i:s', $rule->lastMatchedAt ) : '—' ) . '</td>'; // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- stored UTC display.
			echo '<td>';
			$toggleLabel = $rule->enabled ? __( 'Disable', 'dfence' ) : __( 'Enable', 'dfence' );
			$dryLabel    = $rule->dryRun ? __( 'Dry-run off', 'dfence' ) : __( 'Dry-run on', 'dfence' );
			// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- rowButton() returns fully escaped form HTML (esc_url/esc_attr/esc_html/wp_nonce_field inside); echoing its return is the output.
			echo $this->rowButton( 'toggle', $rule, 'sp_enabled', $rule->enabled ? '0' : '1', $toggleLabel ) . ' ';
			echo $this->rowButton( 'toggle_dry', $rule, 'sp_dry_run', $rule->dryRun ? '0' : '1', $dryLabel ) . ' ';
			echo '<a class="button" href="' . esc_url( add_query_arg( 'sp_edit', $rule->uuid, admin_url( 'admin.php?page=dfence-rules' ) ) ) . '">' . esc_html__( 'Edit', 'dfence' ) . '</a> ';
			echo $this->rowButton( 'duplicate', $rule, null, null, __( 'Duplicate', 'dfence' ) ) . ' ';
			echo $this->rowButton( 'delete', $rule, null, null, __( 'Delete', 'dfence' ), true );
			// phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';
		$this->renderPager( $params, $paged );
	}

	/** @param array<string, mixed> $params */
	private function renderRuleFilters( array $params ): void {
		$f = $params['filters'];
		echo '<form method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '" class="sp-toolbar">';
		wp_nonce_field( 'dfence_view' );
		echo '<input type="hidden" name="page" value="dfence-rules">';
		echo '<div class="sp-field"><label>' . esc_html__( 'Search name', 'dfence' ) . '</label>';
		echo '<input type="search" name="sp_search" value="' . esc_attr( (string) ( $f['search'] ?? '' ) ) . '"></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Action', 'dfence' ) . '</label>';
		echo '<select name="sp_f_action"><option value="">' . esc_html__( 'All', 'dfence' ) . '</option>';
		foreach ( \Dfence\Rules\RuleSchema::ACTIONS as $a ) {
			echo '<option value="' . esc_attr( $a ) . '"' . selected( (string) ( $f['action'] ?? '' ), $a, false ) . '>' . esc_html( $a ) . '</option>';
		}
		echo '</select></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Enabled', 'dfence' ) . '</label>';
		echo '<select name="sp_f_enabled"><option value="">' . esc_html__( 'Any', 'dfence' ) . '</option>';
		echo '<option value="1"' . selected( isset( $f['enabled'] ) && true === $f['enabled'], '1', false ) . '>' . esc_html__( 'Yes', 'dfence' ) . '</option>';
		echo '<option value="0"' . selected( isset( $f['enabled'] ) && false === $f['enabled'], '0', false ) . '>' . esc_html__( 'No', 'dfence' ) . '</option>';
		echo '</select></div>';
		echo '<div class="sp-field"><label>' . esc_html__( 'Per page', 'dfence' ) . '</label>';
		echo '<select name="sp_per_page">';
		foreach ( [ 25, 50, 100 ] as $opt ) {
			echo '<option value="' . esc_attr( (string) $opt ) . '"' . selected( (int) $params['per_page'], $opt, false ) . '>' . esc_html( (string) $opt ) . '</option>';
		}
		echo '</select></div>';
		echo '<div style="display:flex;gap:8px;align-items:center;padding-bottom:2px">';
		echo '<button class="button button-primary" type="submit">' . esc_html__( 'Filter', 'dfence' ) . '</button>';
		echo '<a class="button" href="' . esc_url( admin_url( 'admin.php?page=dfence-rules' ) ) . '">' . esc_html__( 'Clear', 'dfence' ) . '</a>';
		echo '</div>';
		echo '</form>';
	}

	/** @param array<string, mixed> $filters @return array<string, string> */
	private function filterArgs( array $filters ): array {
		$args = [];
		if ( isset( $filters['action'] ) ) {
			$args['sp_f_action'] = (string) $filters['action'];
		}
		if ( isset( $filters['enabled'] ) ) {
			$args['sp_f_enabled'] = $filters['enabled'] ? '1' : '0';
		}
		if ( isset( $filters['dry_run'] ) ) {
			$args['sp_f_dry'] = $filters['dry_run'] ? '1' : '0';
		}
		if ( ! empty( $filters['search'] ) ) {
			$args['sp_search'] = (string) $filters['search'];
		}
		return $args;
	}

	/** @param array<string, mixed> $params @param array<string, mixed> $paged */
	private function renderPager( array $params, array $paged ): void {
		$page  = (int) $paged['page'];
		$pages = (int) $paged['pages'];
		if ( $pages < 2 ) {
			return;
		}
		$base = array_merge( $this->filterArgs( $params['filters'] ), [
			'sp_sort'     => (string) $params['sort'],
			'sp_dir'      => strtolower( (string) $params['dir'] ),
			'sp_per_page' => (string) $params['per_page'],
		] );
		$url = static fn ( int $target ): string => (string) add_query_arg( array_merge( $base, [ 'page' => 'dfence-rules', 'sp_page' => (string) $target ] ), admin_url( 'admin.php' ) );
		echo '<nav class="sp-pager" aria-label="' . esc_attr__( 'Rules pages', 'dfence' ) . '">';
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

	private function conditionsSummary( StoredRule $rule ): string {
		$conditions = $rule->conditions['conditions'] ?? [];
		if ( ! is_array( $conditions ) || [] === $conditions ) {
			return '—';
		}
		$parts = [];
		foreach ( array_slice( $conditions, 0, 2 ) as $condition ) {
			if ( ! is_array( $condition ) || isset( $condition['conditions'] ) ) {
				$parts[] = '…';
				continue;
			}
			$field = (string) ( $condition['field'] ?? '?' );
			$op    = (string) ( $condition['operator'] ?? '' );
			$value = $condition['value'] ?? null;
			$parts[] = $field . ' ' . $op . ( null !== $value ? ' ' . ( is_scalar( $value ) ? (string) $value : '…' ) : '' );
		}
		$op = strtoupper( (string) ( $rule->conditions['operator'] ?? 'AND' ) );
		$more = count( $conditions ) > 2 ? ' +' . ( count( $conditions ) - 2 ) : '';
		return implode( ' ' . $op . ' ', $parts ) . $more;
	}

	private function rowButton( string $action, StoredRule $rule, ?string $field, ?string $value, string $label, bool $confirmDelete = false ): string {
		// wp_json_encode produces a quoted JS string literal; esc_attr keeps
		// it intact inside the HTML attribute. esc_js alone leaves the text
		// unquoted, so a message containing a quote could break the call.
		$confirm = $confirmDelete ? ' onsubmit="return confirm(' . esc_attr( (string) wp_json_encode( __( 'Delete this rule permanently?', 'dfence' ) ) ) . ')"' : '';
		$html    = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline"' . $confirm . '>';
		$html .= wp_nonce_field( 'dfence_rules', '_wpnonce', true, false );
		$html .= '<input type="hidden" name="action" value="dfence_rules">';
		$html .= '<input type="hidden" name="sp_rules_action" value="' . esc_attr( $action ) . '">';
		$html .= '<input type="hidden" name="sp_rule_uuid" value="' . esc_attr( $rule->uuid ) . '">';
		if ( null !== $field ) {
			$html .= '<input type="hidden" name="' . esc_attr( $field ) . '" value="' . esc_attr( (string) $value ) . '">';
		}
		$html .= '<button class="button" type="submit">' . esc_html( $label ) . '</button></form>';
		return $html;
	}

	private function renderEdit( StoredRule $rule ): void {
		echo '<h3 style="margin-top:0">' . esc_html__( 'Edit rule', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html( sprintf(
			/* translators: %s: rule name. */
			__( 'Editing “%s”. Save updates the stored rule; match stats are kept.', 'dfence' ),
			$rule->name
		) ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=dfence-rules' ) ) . '">' . esc_html__( 'Cancel', 'dfence' ) . '</a></p>';

		$payload = [
			'name'     => $rule->name,
			'enabled'  => $rule->enabled,
			'priority' => $rule->priority,
			'action'   => $rule->action,
			'dry_run'  => $rule->dryRun,
			'match'    => $rule->conditions,
			'meta'     => $rule->meta,
		];
		if ( isset( $rule->meta['challenge'] ) && is_array( $rule->meta['challenge'] ) && 'challenge' === $rule->action ) {
			$payload['challenge'] = $rule->meta['challenge'];
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_rules' );
		echo '<input type="hidden" name="action" value="dfence_rules">';
		echo '<input type="hidden" name="sp_rules_action" value="update">';
		echo '<input type="hidden" name="sp_rule_uuid" value="' . esc_attr( $rule->uuid ) . '">';
		echo '<p><label for="sp-edit-json">' . esc_html__( 'Rule JSON', 'dfence' ) . '</label><br>';
		echo '<textarea id="sp-edit-json" name="sp_rule_json" rows="12" cols="80" class="large-text code" required>' . esc_textarea( (string) json_encode( $payload, JSON_PRETTY_PRINT ) ) . '</textarea></p>';
		submit_button( __( 'Save changes', 'dfence' ), 'primary', 'submit', false );
		echo '</form>';
		$this->renderVisualBuilder( $rule );
	}

	private function renderBuilder(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		$this->renderVisualBuilder( null );
		$entitled = $this->bootstrap->entitlements();
		$prefill  = '';
		// "Create rule from this event" handoff (Events trace).
		if ( isset( $_GET['sp_from_event'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only prefill.
			$sample = json_decode( sanitize_text_field( wp_unslash( $_GET['sp_from_event'] ) ), true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- decoded; path/method only.
			if ( is_array( $sample ) ) {
				$path   = isset( $sample['path'] ) && is_string( $sample['path'] ) ? substr( $sample['path'], 0, 512 ) : '/';
				$method = isset( $sample['method'] ) && is_string( $sample['method'] ) ? strtoupper( substr( $sample['method'], 0, 12 ) ) : 'GET';
				$prefill = (string) json_encode( [
					'name'     => 'Rule from event',
					'enabled'  => false,
					'priority' => 100,
					'action'   => 'monitor',
					'dry_run'  => true,
					'match'    => [
						'operator'   => 'AND',
						'conditions' => [
							[ 'field' => 'path', 'operator' => 'equals', 'value' => $path ],
							[ 'field' => 'method', 'operator' => 'equals', 'value' => $method ],
						],
					],
				], JSON_PRETTY_PRINT );
			}
		}
		echo '<div class="sp-subsection">';
		echo '<h3 style="margin-top:0">' . esc_html__( 'Rule templates', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html__( 'Start from a vetted template; it still lands disabled and in dry-run.', 'dfence' ) . '</p><div class="sp-template-row">';
		foreach ( RuleTemplates::all() as $key => $template ) {
			echo '<a class="button" href="' . esc_url( add_query_arg( 'sp_template', $key, admin_url( 'admin.php?page=dfence-rules' ) ) ) . '">' . esc_html( $template['label'] ) . '</a> ';
		}
		echo '</div>';
		if ( isset( $_GET['sp_template'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only prefill, escaped below.
			$template = RuleTemplates::get( sanitize_key( wp_unslash( $_GET['sp_template'] ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- key allowlisted by lookup.
			if ( null !== $template ) {
				$prefill = (string) json_encode( $template['rule'], JSON_PRETTY_PRINT );
			}
		}
		echo '</div>';
		echo '<div class="sp-subsection">';
		echo '<h3 style="margin-top:0">' . esc_html__( 'Add a rule (advanced JSON)', 'dfence' ) . '</h3>';
		$jsonHelp = __( 'Paste a rule as JSON (schema v1). Fields: path, method, query.*, source.class, client.ip/cidr, header, behavior.*, detector.signal. The regex operator and a per-rule challenge profile (difficulty_bits 4–20, ttl_seconds 30–900, cookie_ttl 60–86400, max_attempts 1–10 — challenge action only) are available. Example:', 'dfence' );
		echo '<p>' . esc_html( $jsonHelp ) . '</p>';
		echo '<pre class="sp-example">' . esc_html( (string) json_encode( [
			'name'     => 'Challenge direct campaign requests',
			'enabled'  => false,
			'priority' => 200,
			'action'   => 'challenge',
			'dry_run'  => true,
			'match'    => [
				'operator'   => 'AND',
				'conditions' => [
					[ 'field' => 'path', 'operator' => 'contains', 'value' => '/special-page/' ],
					[ 'field' => 'source.class', 'operator' => 'equals', 'value' => 'direct_or_missing' ],
					[ 'field' => 'query.parameter_exists', 'operator' => 'exists', 'parameter' => 'campaign' ],
				],
			],
		], JSON_PRETTY_PRINT ) ) . '</pre>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_rules' );
		echo '<input type="hidden" name="action" value="dfence_rules">';
		echo '<input type="hidden" name="sp_rules_action" value="create">';
		echo '<div class="sp-field"><label for="sp-rule-json">' . esc_html__( 'Rule JSON', 'dfence' ) . '</label>';
		echo '<textarea id="sp-rule-json" name="sp_rule_json" rows="12" cols="80" class="large-text code" required>' . esc_textarea( $prefill ) . '</textarea></div>';
		submit_button( __( 'Save rule (disabled, dry-run)', 'dfence' ) );
		echo '</form>';
		echo '</div>';
	}

	/**
	 * M7.1 visual builder: flat condition rows compiled to the same
	 * validated JSON the service accepts. Pro fields/operators are
	 * shown disabled-with-explanation on Free (preview, never enforce).
	 * When $editing is set, fields prefill from that rule (flat,
	 * depth-1 rules only) and the form posts `update_visual`.
	 */
	private function renderVisualBuilder( ?StoredRule $editing ): void {
		$prefillName     = $editing ? $editing->name : '';
		$prefillPriority = $editing ? $editing->priority : 100;
		$prefillAction   = $editing ? $editing->action : 'monitor';
		$prefillOp       = $editing ? strtoupper( (string) ( $editing->conditions['operator'] ?? 'AND' ) ) : 'AND';
		$flatConditions  = [];
		if ( null !== $editing ) {
			foreach ( (array) ( $editing->conditions['conditions'] ?? [] ) as $condition ) {
				if ( is_array( $condition ) && ! isset( $condition['conditions'] ) ) {
					$flatConditions[] = $condition;
				}
			}
		}

		$builderTitle = null !== $editing ? __( 'Edit rule (visual builder)', 'dfence' ) : __( 'Add a rule (visual builder)', 'dfence' );
		echo '<h3 style="margin-top:0">' . esc_html( $builderTitle ) . '</h3>';
		echo '<p>' . esc_html__( 'Build a rule from fields. New rules start disabled and in dry-run — simulate before enabling. Allow never bypasses login, authorization, or critical checks.', 'dfence' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sp-builder">';
		wp_nonce_field( 'dfence_rules' );
		echo '<input type="hidden" name="action" value="dfence_rules">';
		echo '<input type="hidden" name="sp_rules_action" value="' . ( null !== $editing ? 'update_visual' : 'create_visual' ) . '">';
		if ( null !== $editing ) {
			echo '<input type="hidden" name="sp_rule_uuid" value="' . esc_attr( $editing->uuid ) . '">';
		}

		echo '<div class="sp-builder-head">';
		echo '<div class="sp-field"><label for="sp-name">' . esc_html__( 'Rule name', 'dfence' ) . '</label>';
		echo '<input id="sp-name" name="sp_name" type="text" required maxlength="191" value="' . esc_attr( $prefillName ) . '" placeholder="' . esc_attr__( 'e.g. Challenge direct campaign requests', 'dfence' ) . '"></div>';

		echo '<div class="sp-field"><label for="sp-priority">' . esc_html__( 'Priority (lower runs first)', 'dfence' ) . '</label>';
		echo '<input id="sp-priority" name="sp_priority" type="number" value="' . esc_attr( (string) $prefillPriority ) . '"></div>';

		echo '<div class="sp-field"><label for="sp-action">' . esc_html__( 'Action', 'dfence' ) . '</label>';
		echo '<select id="sp-action" name="sp_action">';
		foreach ( [
			'monitor'           => __( 'Monitor (record only)', 'dfence' ),
			'challenge'         => __( 'Challenge (browser check)', 'dfence' ),
			'rate_limit'        => __( 'Rate limit (429)', 'dfence' ),
			'block'             => __( 'Block (403)', 'dfence' ),
			'temporary_restrict' => __( 'Temporary restrict', 'dfence' ),
			'allow'             => __( 'Allow (never bypasses critical checks)', 'dfence' ),
		] as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '"' . selected( $prefillAction, $value, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select></div>';

		echo '<div class="sp-field"><label for="sp-group-op">' . esc_html__( 'Combine with', 'dfence' ) . '</label>';
		echo '<select id="sp-group-op" name="sp_group_op"><option value="AND"' . selected( $prefillOp, 'AND', false ) . '>AND (all must match)</option><option value="OR"' . selected( $prefillOp, 'OR', false ) . '>OR (any may match)</option></select></div>';
		echo '</div>';

		$freeFields = [
			'path'                      => 'Path',
			'method'                    => 'HTTP method',
			'query.parameter_exists'    => 'Query parameter exists',
			'query.parameter_value'     => 'Query parameter value',
			'query.parameter_length'    => 'Query parameter length',
			'query.parameter_count'     => 'Query parameter count',
			'query.duplicate_parameter' => 'Query parameter duplicated',
			'source.class'              => 'Traffic source (claimed)',
			'client.ip'                 => 'Client IP',
			'client.cidr'               => 'Client in CIDR',
		];
		$proFields = [
			'header'                   => 'Header',
			'behavior.request_rate'    => 'Request rate',
			'behavior.challenge_state' => 'Challenge state',
			'behavior.verified_browser' => 'Verified browser',
			'detector.signal'          => 'Detector signal',
		];
		$operators = [ 'equals', 'not_equals', 'contains', 'not_contains', 'starts_with', 'ends_with', 'exists', 'not_exists', 'greater_than', 'less_than', 'in', 'not_in', 'glob' ];

		// Five builder rows; each row: field, operator, parameter, value.
		for ( $i = 0; $i < 5; $i++ ) {
			$cond    = $flatConditions[ $i ] ?? [];
			$cField  = is_string( $cond['field'] ?? null ) ? $cond['field'] : '';
			$cOp     = is_string( $cond['operator'] ?? null ) ? $cond['operator'] : 'equals';
			$cParam  = is_string( $cond['parameter'] ?? null ) ? $cond['parameter'] : '';
			$cValue  = isset( $cond['value'] ) && is_scalar( $cond['value'] ) ? (string) $cond['value'] : '';

			echo '<div class="sp-cond-row">';
			echo '<div class="sp-field"><label>' . esc_html__( 'Field', 'dfence' ) . '</label>';
			echo '<select name="sp_cond_field[]">';
			echo '<option value="">—</option>';
			foreach ( $freeFields as $value => $label ) {
				echo '<option value="' . esc_attr( $value ) . '"' . selected( $cField, $value, false ) . '>' . esc_html( $label ) . '</option>';
			}
			foreach ( $proFields as $value => $label ) {
				echo '<option value="' . esc_attr( $value ) . '"' . selected( $cField, $value, false ) . '>' . esc_html( $label ) . '</option>';
			}
			echo '</select></div>';
			echo '<div class="sp-field"><label>' . esc_html__( 'Operator', 'dfence' ) . '</label>';
			echo '<select name="sp_cond_op[]">';
			foreach ( $operators as $op ) {
				echo '<option value="' . esc_attr( $op ) . '"' . selected( $cOp, $op, false ) . '>' . esc_html( $op ) . '</option>';
			}
			echo '<option value="regex"' . selected( $cOp, 'regex', false ) . '>' . esc_html__( 'regex', 'dfence' ) . '</option>';
			echo '</select></div>';
			echo '<div class="sp-field"><label>' . esc_html__( 'Parameter', 'dfence' ) . '</label>';
			echo '<input type="text" name="sp_cond_param[]" value="' . esc_attr( $cParam ) . '" placeholder="campaign"></div>';
			echo '<div class="sp-field"><label>' . esc_html__( 'Value', 'dfence' ) . '</label>';
			echo '<input type="text" name="sp_cond_value[]" value="' . esc_attr( $cValue ) . '"></div>';
			echo '</div>';
		}

		echo '<label class="sp-check"><input type="checkbox" name="sp_enabled" value="1"' . checked( null !== $editing && $editing->enabled, true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Enable immediately (still dry-run until you turn dry-run off)', 'dfence' ) . '</span></span></label>';
		echo '<label class="sp-check"><input type="checkbox" name="sp_no_dry_run" value="1"' . checked( null !== $editing && ! $editing->dryRun, true, false ) . '> '
			. '<span class="sp-check-text"><span>' . esc_html__( 'Turn dry-run OFF (rule may enforce once enabled — simulate first)', 'dfence' ) . '</span></span></label>';
		submit_button( null !== $editing ? __( 'Save changes', 'dfence' ) : __( 'Save rule', 'dfence' ) );
		echo '</form>';
	}

	private function renderSimulation(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		echo '<h3 style="margin-top:0">' . esc_html__( 'Simulate', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html__( 'Test enabled rules against a sample request. This evaluates a sanitized sample only — it never executes a route or sends a real request.', 'dfence' ) . '</p>';

		if ( isset( $_GET['sp_sim'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only reflection of own redirect result, escaped below.
			$sim = json_decode( sanitize_text_field( wp_unslash( $_GET['sp_sim'] ) ), true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- decoded, then every field escaped on output.
			if ( is_array( $sim ) ) {
				echo '<div class="notice notice-info"><p>';
				echo '<strong>' . esc_html__( 'Simulation result:', 'dfence' ) . '</strong> ';
				echo esc_html( sprintf(
					/* translators: 1: action, 2: reason code. */
					__( 'action=%1$s reason=%2$s', 'dfence' ),
					(string) ( $sim['action'] ?? '?' ),
					(string) ( $sim['reason'] ?? '?' )
				) );
				if ( ! empty( $sim['matched'] ) && is_array( $sim['matched'] ) ) {
					echo '<br>' . esc_html__( 'Matched:', 'dfence' ) . ' ' . esc_html( implode( ', ', array_map( static fn ( $v ): string => (string) $v, $sim['matched'] ) ) );
				}
				echo '</p></div>';
			}
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'dfence_rules' );
		echo '<input type="hidden" name="action" value="dfence_rules">';
		echo '<input type="hidden" name="sp_rules_action" value="simulate">';
		echo '<div class="sp-field"><label for="sp-sim-json">' . esc_html__( 'Sample request JSON (path, method, query, source_class, client_ip)', 'dfence' ) . '</label>';
		echo '<textarea id="sp-sim-json" name="sp_rule_json" rows="6" cols="80" class="large-text code">{"path":"/special-page/","method":"GET","query":{"campaign":"spring"},"source_class":"direct_or_missing"}</textarea></div>';
		submit_button( __( 'Run simulation', 'dfence' ), '', '', false );
		echo '</form>';
	}

	private function renderImportExport(): void {
		echo '<h3 style="margin-top:0">' . esc_html__( 'Import / export', 'dfence' ) . '</h3>';
		echo '<p>' . esc_html__( 'Imports are validated item-by-item before anything is saved, and always land disabled + dry-run.', 'dfence' ) . '</p>';

		echo '<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;line-height:1">';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" enctype="multipart/form-data" style="display:flex;gap:10px;align-items:center;margin:0">';
		wp_nonce_field( 'dfence_rules' );
		echo '<input type="hidden" name="action" value="dfence_rules">';
		echo '<input type="hidden" name="sp_rules_action" value="import">';
		echo '<input type="file" name="sp_import_file" accept="application/json" required>';
		echo '<button class="button" type="submit">' . esc_html__( 'Import', 'dfence' ) . '</button>';
		echo '</form>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin:0">';
		wp_nonce_field( 'dfence_rules' );
		echo '<input type="hidden" name="action" value="dfence_rules">';
		echo '<input type="hidden" name="sp_rules_action" value="export">';
		echo '<button class="button" type="submit">' . esc_html__( 'Export all rules (JSON)', 'dfence' ) . '</button>';
		echo '</form>';

		echo '</div>';
	}

	private function renderNotices(): void {
		if ( isset( $_REQUEST['_wpnonce'] ) ) {
			check_admin_referer( 'dfence_view' );
		}
		if ( isset( $_GET['sp_ok'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- notice reflection, escaped.
			$ok = sanitize_key( wp_unslash( $_GET['sp_ok'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
			$messages = [
				'rule_created'  => __( 'Rule created (disabled, dry-run). Simulate it, then enable.', 'dfence' ),
				'rule_updated'  => __( 'Rule updated.', 'dfence' ),
				'rule_deleted'  => __( 'Rule deleted.', 'dfence' ),
				'rule_enabled'  => __( 'Rule enabled.', 'dfence' ),
				'rule_disabled' => __( 'Rule disabled.', 'dfence' ),
				'rule_dry_on'   => __( 'Dry-run turned ON.', 'dfence' ),
				'rule_dry_off'  => __( 'Dry-run turned OFF.', 'dfence' ),
				'rule_duplicated' => __( 'Rule duplicated (disabled, dry-run).', 'dfence' ),
				'bulk_done'     => __( 'Bulk action applied.', 'dfence' ),
				'import_done'   => __( 'Import finished.', 'dfence' ),
			];
			if ( isset( $messages[ $ok ] ) ) {
				echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $messages[ $ok ] ) . '</p></div>';
			}
		}
		if ( isset( $_GET['sp_requires_pro'] ) && '1' === (string) wp_unslash( $_GET['sp_requires_pro'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- strict string compare.
			echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html__( 'This rule uses fields or operators that are not available in this edition. It is saved, but those conditions never match here (the rule is inert, never an accidental allow).', 'dfence' ) . '</p></div>';
		}
		if ( isset( $_GET['sp_error'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- notice reflection, escaped.
			echo '<div class="notice notice-error"><p>';
			$err = sanitize_key( wp_unslash( $_GET['sp_error'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
			if ( 'invalid_rule' === $err && isset( $_GET['sp_errors'] ) ) {
				$errors = json_decode( sanitize_text_field( wp_unslash( $_GET['sp_errors'] ) ), true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- decoded, escaped on output.
				if ( is_array( $errors ) ) {
					echo esc_html( implode( ' ', array_map( static fn ( $v ): string => (string) $v, $errors ) ) );
				} else {
					echo esc_html__( 'That rule is invalid. Check the JSON and try again.', 'dfence' );
				}
			} else {
				echo esc_html__( 'Something went wrong. Please try again.', 'dfence' );
			}
			echo '</p></div>';
		}
	}
}
