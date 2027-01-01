<?php
/**
 * Smart Rules schema constants (docs/RULE-ENGINE.md).
 * Strict allowlists: fields, operators, actions. Anything outside is
 * rejected at save/import time, never evaluated against live traffic.
 *
 * Condition shape:
 *   {field, operator, value?, parameter?}
 * Group shape:
 *   {operator: AND|OR, conditions: [condition|group, ...]}
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

final class RuleSchema {

	public const VERSION = 1;

	/** Free-edition hard bounds (FREEMIUM.md §3.2); Pro raises via facade. */
	public const MAX_JSON_BYTES   = 16384;
	public const MAX_VALUE_BYTES  = 512;
	public const MAX_EXPIRES_DAYS = 3650;

	/** @var string[] */
	public const FIELDS_FREE = [
		'path',
		'method',
		'query.parameter_exists',
		'query.parameter_value',
		'query.parameter_length',
		'query.parameter_count',
		'query.duplicate_parameter',
		'source.class',
		'client.ip',
		'client.cidr',
	];

	/** Fields requiring Pro (checked via EntitlementService). */
	public const FIELDS_PRO = [
		'header',
		'behavior.request_rate',
		'behavior.challenge_state',
		'behavior.verified_browser',
		'detector.signal',
		'country.code',
	];

	/** @var string[] */
	public const OPERATORS_FREE = [
		'equals',
		'not_equals',
		'contains',
		'not_contains',
		'starts_with',
		'ends_with',
		'exists',
		'not_exists',
		'greater_than',
		'less_than',
		'in',
		'not_in',
		'glob',
	];

	/** Operator requiring Pro: bounded regex (RULE-ENGINE §10). */
	public const OPERATOR_PRO = 'regex';

	/** @var string[] */
	public const ACTIONS = [
		'allow',
		'monitor',
		'rate_limit',
		'challenge',
		'block',
		'temporary_restrict',
	];

	/** @var string[] Allowlisted headers matchable by Pro rules. */
	public const HEADERS = [
		'user-agent',
		'accept',
		'accept-language',
		'content-type',
	];

	public static function fieldRequiresPro( string $field ): bool {
		return in_array( $field, self::FIELDS_PRO, true );
	}

	public static function isKnownField( string $field ): bool {
		return in_array( $field, self::FIELDS_FREE, true )
			|| in_array( $field, self::FIELDS_PRO, true );
	}
}
