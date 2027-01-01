<?php
/**
 * Smart Rules admin actions (M7). Every mutation: capability check
 * (manage_options) + nonce (check_admin_referer) + RuleService
 * validation (schema + entitlements). Redirect-with-notice pattern;
 * errors shown inline at the top, values preserved via session-free
 * query reflection only for the safe subset (no secrets in URLs).
 *
 * POST actions: sp_rules_create, sp_rules_update, sp_rules_delete,
 * sp_rules_toggle, sp_rules_import, sp_rules_export (download),
 * sp_rules_simulate.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;
use Dfence\Rules\RuleRepository;
use Dfence\Rules\RuleService;

final class RulesController {

	public function __construct(
		private readonly RuleService $service,
		private readonly RuleRepository $rules,
		private readonly \Dfence\Licensing\EntitlementService $entitlements,
	) {}

	/** Unified admin-post dispatcher. */
	public function handle(): void {
		$this->guard();

		check_admin_referer( 'dfence_rules' );
		$action = isset( $_POST['sp_rules_action'] ) ? sanitize_key( wp_unslash( $_POST['sp_rules_action'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitize_key + allowlist match below.

		match ( $action ) {
			'create'   => $this->create(),
			'create_visual' => $this->createVisual(),
			'update'   => $this->update(),
			'update_visual' => $this->updateVisual(),
			'delete'   => $this->delete(),
			'toggle'   => $this->toggle(),
			'toggle_dry' => $this->toggleDryRun(),
			'duplicate' => $this->duplicate(),
			'bulk'     => $this->bulk(),
			'import'   => $this->import(),
			'export'   => $this->export(),
			'simulate' => $this->simulate(),
			default    => $this->redirect( [ 'sp_error' => 'unknown_action' ] ),
		};
	}

	private function guard(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'dfence' ) );
		}
		check_admin_referer( 'dfence_rules' );
	}

	/** @return array<string, mixed> */
	private function payload(): array {
		check_admin_referer( 'dfence_rules' );
		$raw = isset( $_POST['sp_rule_json'] ) && is_string( $_POST['sp_rule_json'] ) ? wp_unslash( $_POST['sp_rule_json'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- JSON-decoded then strictly validated by RuleService.
		$data = json_decode( (string) $raw, true );
		return is_array( $data ) ? $data : [];
	}

	private function create(): void {
		$result = $this->service->create( $this->payload() );
		if ( ! $result['ok'] ) {
			$this->redirect( [
				'sp_error'        => 'invalid_rule',
				'sp_errors'       => rawurlencode( (string) json_encode( $result['errors'] ) ),
				'sp_requires_pro' => $result['requires_pro'] ? '1' : '0',
			] );
			return;
		}
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => 'rule_created' ] );
	}

	private function createVisual(): void {
		check_admin_referer( 'dfence_rules' );
		$rows = [
			'sp_name'       => isset( $_POST['sp_name'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_name'] ) ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized + schema-validated in service.
			'sp_priority'   => isset( $_POST['sp_priority'] ) ? (int) wp_unslash( $_POST['sp_priority'] ) : 100, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast.
			'sp_action'     => isset( $_POST['sp_action'] ) ? sanitize_key( wp_unslash( $_POST['sp_action'] ) ) : 'monitor', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted in compiler + validator.
			'sp_group_op'   => isset( $_POST['sp_group_op'] ) ? sanitize_key( wp_unslash( $_POST['sp_group_op'] ) ) : 'AND', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted in compiler.
			'sp_enabled'    => isset( $_POST['sp_enabled'] ),
			'sp_dry_run'    => ! isset( $_POST['sp_no_dry_run'] ),
			// sanitize_key() would strip the dots out of compound field
			// names (query.parameter_value, behavior.*, detector.signal,
			// client.ip/cidr, source.class) and silently corrupt every one
			// of them into "Unknown condition field" at validation time —
			// confirmed live: every field but path/method broke. The
			// schema allowlist in RuleValidator is the actual gate, so
			// sanitize_text_field() (as already used for param/value
			// below) is enough here.
			'sp_cond_field' => isset( $_POST['sp_cond_field'] ) && is_array( $_POST['sp_cond_field'] ) ? array_map( static fn ( $v ): string => sanitize_text_field( wp_unslash( (string) $v ) ), $_POST['sp_cond_field'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- sanitized + allowlist-validated.
			'sp_cond_op'    => isset( $_POST['sp_cond_op'] ) && is_array( $_POST['sp_cond_op'] ) ? array_map( static fn ( $v ): string => sanitize_key( wp_unslash( (string) $v ) ), $_POST['sp_cond_op'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- as above.
			'sp_cond_param' => isset( $_POST['sp_cond_param'] ) && is_array( $_POST['sp_cond_param'] ) ? array_map( static fn ( $v ): string => sanitize_text_field( wp_unslash( (string) $v ) ), $_POST['sp_cond_param'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- capped in validator.
			'sp_cond_value' => isset( $_POST['sp_cond_value'] ) && is_array( $_POST['sp_cond_value'] ) ? array_map( static fn ( $v ): string => sanitize_text_field( wp_unslash( (string) $v ) ), $_POST['sp_cond_value'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- capped in validator.
		];
		$payload = RuleFormCompiler::compile( $rows );
		$result  = $this->service->create( $payload );
		if ( ! $result['ok'] ) {
			$this->redirect( [
				'sp_error'        => 'invalid_rule',
				'sp_errors'       => rawurlencode( (string) json_encode( $result['errors'] ) ),
				'sp_requires_pro' => $result['requires_pro'] ? '1' : '0',
			] );
			return;
		}
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => 'rule_created' ] );
	}

	private function update(): void {
		$uuid   = $this->uuid();
		$result = $this->service->update( $uuid, $this->payload() );
		if ( ! $result['ok'] ) {
			$this->redirect( [
				'sp_error'        => 'invalid_rule',
				'sp_errors'       => rawurlencode( (string) json_encode( $result['errors'] ) ),
				'sp_requires_pro' => $result['requires_pro'] ? '1' : '0',
			] );
			return;
		}
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => 'rule_updated' ] );
	}

	private function delete(): void {
		$this->service->delete( $this->uuid() );
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => 'rule_deleted' ] );
	}

	/** @return array<string, mixed> */
	private function visualRows(): array {
		check_admin_referer( 'dfence_rules' );
		return [
			'sp_name'       => isset( $_POST['sp_name'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_name'] ) ) : '', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized + schema-validated in service.
			'sp_priority'   => isset( $_POST['sp_priority'] ) ? (int) wp_unslash( $_POST['sp_priority'] ) : 100, // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast.
			'sp_action'     => isset( $_POST['sp_action'] ) ? sanitize_key( wp_unslash( $_POST['sp_action'] ) ) : 'monitor', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted in compiler + validator.
			'sp_group_op'   => isset( $_POST['sp_group_op'] ) ? sanitize_key( wp_unslash( $_POST['sp_group_op'] ) ) : 'AND', // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted in compiler.
			'sp_enabled'    => isset( $_POST['sp_enabled'] ),
			'sp_dry_run'    => ! isset( $_POST['sp_no_dry_run'] ),
			// See createVisual() above: sanitize_text_field(), not
			// sanitize_key(), or every compound field name loses its dots.
			'sp_cond_field' => isset( $_POST['sp_cond_field'] ) && is_array( $_POST['sp_cond_field'] ) ? array_map( static fn ( $v ): string => sanitize_text_field( wp_unslash( (string) $v ) ), $_POST['sp_cond_field'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- sanitized + allowlist-validated.
			'sp_cond_op'    => isset( $_POST['sp_cond_op'] ) && is_array( $_POST['sp_cond_op'] ) ? array_map( static fn ( $v ): string => sanitize_key( wp_unslash( (string) $v ) ), $_POST['sp_cond_op'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- as above.
			'sp_cond_param' => isset( $_POST['sp_cond_param'] ) && is_array( $_POST['sp_cond_param'] ) ? array_map( static fn ( $v ): string => sanitize_text_field( wp_unslash( (string) $v ) ), $_POST['sp_cond_param'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- capped in validator.
			'sp_cond_value' => isset( $_POST['sp_cond_value'] ) && is_array( $_POST['sp_cond_value'] ) ? array_map( static fn ( $v ): string => sanitize_text_field( wp_unslash( (string) $v ) ), $_POST['sp_cond_value'] ) : [], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- capped in validator.
		];
	}

	private function updateVisual(): void {
		$uuid    = $this->uuid();
		$payload = RuleFormCompiler::compile( $this->visualRows() );
		$result  = $this->service->update( $uuid, $payload );
		if ( ! $result['ok'] ) {
			$this->redirect( [
				'sp_error'        => 'invalid_rule',
				'sp_errors'       => rawurlencode( (string) json_encode( $result['errors'] ) ),
				'sp_requires_pro' => $result['requires_pro'] ? '1' : '0',
			] );
			return;
		}
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => 'rule_updated' ] );
	}

	private function toggleDryRun(): void {
		check_admin_referer( 'dfence_rules' );
		$dry = isset( $_POST['sp_dry_run'] ) ? '1' === sanitize_text_field( wp_unslash( $_POST['sp_dry_run'] ) ) : false; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- strict string compare.
		$this->service->setDryRun( $this->uuid(), $dry );
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => $dry ? 'rule_dry_on' : 'rule_dry_off' ] );
	}

	private function duplicate(): void {
		$result = $this->service->duplicate( $this->uuid() );
		if ( ! $result['ok'] ) {
			$this->redirect( [
				'sp_error'  => 'invalid_rule',
				'sp_errors' => rawurlencode( (string) json_encode( $result['errors'] ) ),
			] );
			return;
		}
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => 'rule_duplicated' ] );
	}

	/**
	 * Bulk import/export gate (FREEMIUM §3.2): bulk operations and
	 * file import/export require `rules.bulk_import_export` (Pro+).
	 * Previously ungated — Free could bulk-delete and import files.
	 */
	private function requireBulkEntitlement(): void {
		if ( ! $this->entitlements->can( 'rules.bulk_import_export' ) ) {
			$this->redirect( [
				'sp_error'        => 'invalid_rule',
				'sp_requires_pro' => '1',
			] );
		}
	}

	private function bulk(): void {
		check_admin_referer( 'dfence_rules' );
		$this->requireBulkEntitlement();
		$op = isset( $_POST['sp_bulk_op'] ) ? sanitize_key( wp_unslash( $_POST['sp_bulk_op'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- allowlisted below.
		$ids = [];
		$bulk = isset( $_POST['sp_bulk'] ) && is_array( $_POST['sp_bulk'] ) ? wp_unslash( $_POST['sp_bulk'] ) : []; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- per-item uuid validated below.
		foreach ( $bulk as $candidate ) {
			$candidate = sanitize_text_field( wp_unslash( (string) $candidate ) );
			if ( 1 === preg_match( '/^[0-9a-f-]{36}$/i', $candidate ) ) {
				$ids[] = $candidate;
			}
		}
		$done = 0;
		foreach ( $ids as $uuid ) {
			$ok = match ( $op ) {
				'enable'     => $this->service->setEnabled( $uuid, true ),
				'disable'    => $this->service->setEnabled( $uuid, false ),
				'dry_on'     => $this->service->setDryRun( $uuid, true ),
				'dry_off'    => $this->service->setDryRun( $uuid, false ),
				'delete'     => $this->service->delete( $uuid ),
				default      => false,
			};
			if ( $ok ) {
				$done++;
			}
		}
		if ( $done > 0 ) {
			Bootstrap::bumpPolicyVersion();
		}
		$this->redirect( [ 'sp_ok' => 'bulk_done', 'sp_bulk_count' => (string) $done ] );
	}

	private function toggle(): void {
		check_admin_referer( 'dfence_rules' );
		$enabled = isset( $_POST['sp_enabled'] ) ? '1' === sanitize_text_field( wp_unslash( $_POST['sp_enabled'] ) ) : false; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- strict string compare.
		$this->service->setEnabled( $this->uuid(), $enabled );
		Bootstrap::bumpPolicyVersion();
		$this->redirect( [ 'sp_ok' => $enabled ? 'rule_enabled' : 'rule_disabled' ] );
	}

	private function import(): void {
		check_admin_referer( 'dfence_rules' );
		$this->requireBulkEntitlement();
		$json = '';
		if ( isset( $_FILES['sp_import_file'] ) && is_array( $_FILES['sp_import_file'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- file validated below (type/size/JSON schema).
			$tmp = isset( $_FILES['sp_import_file']['tmp_name'] ) && is_string( $_FILES['sp_import_file']['tmp_name'] ) ? sanitize_text_field( wp_unslash( $_FILES['sp_import_file']['tmp_name'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- unslashed+sanitized, is_uploaded_file checked below.
			if ( '' !== $tmp && is_uploaded_file( $tmp ) ) {
				$contents = file_get_contents( $tmp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- uploaded JSON, size-capped in service.
				$json     = is_string( $contents ) ? $contents : '';
			}
		}
		$result = $this->service->importJson( $json );
		if ( $result['imported'] > 0 ) {
			Bootstrap::bumpPolicyVersion();
		}
		$this->redirect( [
			'sp_ok'     => 'import_done',
			'sp_import' => (string) $result['imported'],
			'sp_skip'   => (string) $result['skipped'],
			'sp_errors' => rawurlencode( (string) json_encode( $result['errors'] ) ),
		] );
	}

	private function export(): void {
		// Export on Free is single-rule only; the controller exports
		// ALL rules, so gate the bulk export behind the same key.
		$this->requireBulkEntitlement();
		$json = $this->service->exportJson( $this->rules->all() );
		header( 'Content-Type: application/json' );
		header( 'Content-Disposition: attachment; filename="dfence-rules.json"' );
		header( 'Cache-Control: no-store' );
		echo $json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON download built from stored (validated) rules; admin-only action.
		exit;
	}

	private function simulate(): void {
		$sample = $this->payload();
		$result = $this->service->simulate( $sample, $this->rules->enabledRules() );
		$this->redirect( [
			'sp_sim' => rawurlencode( (string) json_encode( $result ) ),
		] );
	}

	private function uuid(): string {
		check_admin_referer( 'dfence_rules' );
		$uuid = isset( $_POST['sp_rule_uuid'] ) ? sanitize_text_field( wp_unslash( $_POST['sp_rule_uuid'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized + DB-prepared lookups.
		return preg_match( '/^[0-9a-f-]{36}$/i', $uuid ) ? $uuid : '';
	}

	/** @param array<string, string> $args */
	private function redirect( array $args ): void {
		wp_safe_redirect( wp_nonce_url( add_query_arg( $args, admin_url( 'admin.php?page=dfence-rules' ) ), 'dfence_view' ) );
		exit;
	}
}
