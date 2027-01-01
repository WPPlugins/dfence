<?php
/**
 * Visual-builder compiler (M7.1): turns flat form rows into the
 * validated rule JSON shape. Pure function — unit-tested without WP.
 * Output goes through RuleService/RuleValidator like any other path;
 * the compiler itself never bypasses validation or entitlements.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Rules\RuleSchema;

final class RuleFormCompiler {

	/**
	 * @param array<string, mixed> $form Sanitized form fields:
	 *   sp_name, sp_priority, sp_action, sp_group_op,
	 *   sp_cond_field[], sp_cond_op[], sp_cond_param[], sp_cond_value[],
	 *   sp_enabled, sp_dry_run
	 * @return array<string, mixed> Rule payload for RuleService.
	 */
	public static function compile( array $form ): array {
		$fields  = self::list( $form['sp_cond_field'] ?? [] );
		$ops     = self::list( $form['sp_cond_op'] ?? [] );
		$params  = self::list( $form['sp_cond_param'] ?? [] );
		$values  = self::list( $form['sp_cond_value'] ?? [] );

		$conditions = [];
		$count      = max( count( $fields ), count( $ops ), count( $values ) );
		for ( $i = 0; $i < $count; $i++ ) {
			$field = (string) ( $fields[ $i ] ?? '' );
			if ( '' === $field ) {
				continue;
			}
			$condition = [
				'field'    => $field,
				'operator' => (string) ( $ops[ $i ] ?? 'equals' ),
			];
			$param = (string) ( $params[ $i ] ?? '' );
			if ( '' !== $param ) {
				$condition['parameter'] = $param;
			}
			$operator = $condition['operator'];
			if ( ! in_array( $operator, [ 'exists', 'not_exists' ], true ) ) {
				$condition['value'] = self::coerce( (string) ( $values[ $i ] ?? '' ), $field );
			}
			$conditions[] = $condition;
		}

		$groupOp = strtoupper( (string) ( $form['sp_group_op'] ?? 'AND' ) );
		if ( ! in_array( $groupOp, [ 'AND', 'OR' ], true ) ) {
			$groupOp = 'AND';
		}

		$action = (string) ( $form['sp_action'] ?? 'monitor' );
		if ( ! in_array( $action, RuleSchema::ACTIONS, true ) ) {
			$action = 'monitor';
		}

		return [
			'name'     => substr( (string) ( $form['sp_name'] ?? 'Untitled rule' ), 0, 191 ),
			'enabled'  => ! empty( $form['sp_enabled'] ),
			'priority' => isset( $form['sp_priority'] ) ? (int) $form['sp_priority'] : 100,
			'action'   => $action,
			'dry_run'  => ! isset( $form['sp_dry_run'] ) || ! empty( $form['sp_dry_run'] ),
			'match'    => [
				'operator'   => $groupOp,
				'conditions' => $conditions,
			],
		];
	}

	/** Numeric/boolean-looking values for length/count fields stay typed. */
	private static function coerce( string $value, string $field ): mixed {
		if ( in_array( $field, [ 'query.parameter_length', 'query.parameter_count' ], true ) && is_numeric( $value ) ) {
			return (int) $value;
		}
		if ( 'true' === $value ) {
			return true;
		}
		if ( 'false' === $value ) {
			return false;
		}
		return $value;
	}

	/** @return string[] */
	private static function list( mixed $value ): array {
		if ( is_array( $value ) ) {
			$out = [];
			foreach ( $value as $item ) {
				$out[] = is_string( $item ) ? $item : ( is_scalar( $item ) ? (string) $item : '' );
			}
			return $out;
		}
		return is_string( $value ) ? [ $value ] : [];
	}
}
