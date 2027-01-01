<?php
/**
 * Save-time rule validation (RULE-ENGINE §10).
 * Rejects invalid or over-limit rules BEFORE they can touch live
 * traffic. Entitlement-aware: Pro fields/operators are flagged with
 * requires_pro (previewable in simulation, never silently allowed
 * to enforce on Free). Never accepts PHP callbacks or executable code.
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

use Dfence\Challenge\ChallengeProfile;
use Dfence\Licensing\EntitlementService;
use Dfence\Licensing\Limits;

final class RuleValidator {

	public function __construct(
		private readonly EntitlementService $entitlements,
	) {}

	/**
	 * @param array<string, mixed> $rule Decoded rule array (schema v1).
	 * @return array{ok: bool, errors: string[], requires_pro: bool}
	 */
	public function validate( array $rule ): array {
		$errors      = [];
		$requiresPro = false;

		$json = json_encode( $rule );
		if ( false === $json || strlen( $json ) > RuleSchema::MAX_JSON_BYTES ) {
			$errors[] = 'Rule JSON exceeds maximum size.';
			return [ 'ok' => false, 'errors' => $errors, 'requires_pro' => false ];
		}

		$action = $rule['action'] ?? null;
		if ( ! is_string( $action ) || ! in_array( $action, RuleSchema::ACTIONS, true ) ) {
			$errors[] = 'Invalid action.';
		}

		$match = $rule['match'] ?? null;
		if ( ! is_array( $match ) ) {
			$errors[] = 'Missing match group.';
			return [ 'ok' => false, 'errors' => $errors, 'requires_pro' => $requiresPro ];
		}

		// Advanced challenge profile (Pro): per-rule challenge tuning.
		// Only meaningful on a challenge rule; unknown keys are
		// rejected so a typo cannot silently do nothing.
		$challenge = $rule['challenge'] ?? null;
		if ( null !== $challenge ) {
			if ( ! is_array( $challenge ) ) {
				$errors[] = 'Challenge profile must be an object.';
			} else {
				$unknown = ChallengeProfile::unknownKeys( $challenge );
				if ( [] !== $unknown ) {
					$errors[] = 'Unknown challenge profile key(s): ' . implode( ', ', $unknown ) . '.';
				}
				if ( 'challenge' !== $action ) {
					$errors[] = 'A challenge profile is only valid with action "challenge".';
				}
			}
		}

		// Pro is uncapped; null must never become 12/3 via ?? fallback.
		$maxConditions = Limits::ceiling( $this->entitlements->limit( 'rules.max_conditions' ) );
		$maxDepth      = Limits::ceiling( $this->entitlements->limit( 'rules.max_depth' ) );

		$count = 0;
		$this->validateGroup( $match, 0, $maxConditions, $maxDepth, $errors, $count, $requiresPro );

		if ( $count > $maxConditions ) {
			$errors[] = sprintf( 'Too many conditions (%d > %d).', $count, $maxConditions );
		}

		return [
			'ok'           => [] === $errors,
			'errors'       => $errors,
			'requires_pro' => $requiresPro,
		];
	}

	/**
	 * @param array<string, mixed> $group
	 * @param string[]             $errors
	 */
	private function validateGroup( array $group, int $depth, int $maxConditions, int $maxDepth, array &$errors, int &$count, bool &$requiresPro ): void {
		if ( $depth > $maxDepth ) {
			$errors[] = 'Condition groups nested too deeply.';
			return;
		}
		$op = $group['operator'] ?? null;
		if ( ! in_array( $op, [ 'AND', 'OR' ], true ) ) {
			$errors[] = 'Group operator must be AND or OR.';
			return;
		}
		$conditions = $group['conditions'] ?? null;
		if ( ! is_array( $conditions ) || [] === $conditions ) {
			$errors[] = 'Group must contain at least one condition.';
			return;
		}
		foreach ( $conditions as $condition ) {
			if ( ! is_array( $condition ) ) {
				$errors[] = 'Condition must be an object.';
				continue;
			}
			if ( isset( $condition['conditions'] ) ) {
				$this->validateGroup( $condition, $depth + 1, $maxConditions, $maxDepth, $errors, $count, $requiresPro );
				continue;
			}
			$count++;
			$this->validateCondition( $condition, $errors, $requiresPro );
		}
	}

	/**
	 * @param array<string, mixed> $condition
	 * @param string[]             $errors
	 */
	private function validateCondition( array $condition, array &$errors, bool &$requiresPro ): void {
		$field = $condition['field'] ?? null;
		if ( ! is_string( $field ) || ! RuleSchema::isKnownField( $field ) ) {
			$errors[] = 'Unknown condition field.';
			return;
		}
		if ( RuleSchema::fieldRequiresPro( $field ) ) {
			// Feature keys mirror FREEMIUM §3.2 exactly; detector.signal
			// is the one field whose key is not "<prefix>.<head>".
			$featureKey = 'detector.signal' === $field
				? 'rules.field.detector_signal'
				: 'rules.field.' . explode( '.', $field )[0];
			if ( ! $this->entitlements->can( $featureKey ) ) {
				$requiresPro = true;
			}
		}
		if ( 'header' === $field ) {
			$name = $condition['parameter'] ?? null;
			if ( ! is_string( $name ) || ! in_array( strtolower( $name ), RuleSchema::HEADERS, true ) ) {
				$errors[] = 'Header not in allowlist.';
			}
		}

		$operator = $condition['operator'] ?? null;
		if ( ! is_string( $operator ) ) {
			$errors[] = 'Missing operator.';
			return;
		}
		if ( RuleSchema::OPERATOR_PRO === $operator && ! $this->entitlements->can( 'rules.operator.regex' ) ) {
			$requiresPro = true;
		} elseif ( ! in_array( $operator, RuleSchema::OPERATORS_FREE, true ) && RuleSchema::OPERATOR_PRO !== $operator ) {
			$errors[] = 'Unknown operator.';
			return;
		}

		if ( in_array( $operator, [ 'exists', 'not_exists' ], true ) ) {
			return;
		}
		$value = $condition['value'] ?? null;
		if ( null === $value ) {
			$errors[] = 'Condition value required.';
			return;
		}
		if ( is_string( $value ) && strlen( $value ) > RuleSchema::MAX_VALUE_BYTES ) {
			$errors[] = 'Condition value too long.';
		}
		if ( is_array( $value ) && count( $value ) > 20 ) {
			$errors[] = 'Condition value list too long.';
		}
	}
}
