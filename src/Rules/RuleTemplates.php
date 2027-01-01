<?php
/**
 * Built-in rule templates (FREEMIUM §3.2: Pro+ convenience).
 * Each template is a complete schema-v1 rule; using one still goes
 * through RuleValidator and lands disabled + dry-run like any new
 * rule. Templates are convenience, not a bypass.
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

final class RuleTemplates {

	/** @return array<string, array{label: string, rule: array<string, mixed>}> */
	public static function all(): array {
		return [
			'challenge-direct-campaign' => [
				'label' => __( 'Challenge direct campaign traffic', 'dfence' ),
				'rule'  => [
					'name'     => 'Challenge direct campaign requests',
					'action'   => 'challenge',
					'enabled'  => false,
					'priority' => 200,
					'dry_run'  => true,
					'match'    => [
						'operator'   => 'AND',
						'conditions' => [
							[ 'field' => 'source.class', 'operator' => 'equals', 'value' => 'direct_or_missing' ],
							[ 'field' => 'query.parameter_exists', 'operator' => 'exists', 'parameter' => 'campaign' ],
						],
					],
				],
			],
			'block-config-probe' => [
				'label' => __( 'Block wp-config probing', 'dfence' ),
				'rule'  => [
					'name'     => 'Block wp-config probing',
					'action'   => 'block',
					'enabled'  => false,
					'priority' => 50,
					'dry_run'  => true,
					'match'    => [
						'operator'   => 'OR',
						'conditions' => [
							[ 'field' => 'path', 'operator' => 'contains', 'value' => 'wp-config' ],
							[ 'field' => 'path', 'operator' => 'contains', 'value' => '.env' ],
							[ 'field' => 'path', 'operator' => 'contains', 'value' => '.git/' ],
						],
					],
				],
			],
			'block-xmlrpc' => [
				'label' => __( 'Block XML-RPC requests', 'dfence' ),
				'rule'  => [
					'name'     => 'Block XML-RPC',
					'action'   => 'block',
					'enabled'  => false,
					'priority' => 80,
					'dry_run'  => true,
					'match'    => [
						'operator'   => 'AND',
						'conditions' => [
							[ 'field' => 'path', 'operator' => 'contains', 'value' => 'xmlrpc.php' ],
						],
					],
				],
			],
			'rate-limit-heavy-search' => [
				'label' => __( 'Rate-limit heavy search queries', 'dfence' ),
				'rule'  => [
					'name'     => 'Rate-limit long search queries',
					'action'   => 'rate_limit',
					'enabled'  => false,
					'priority' => 300,
					'dry_run'  => true,
					'match'    => [
						'operator'   => 'AND',
						'conditions' => [
							[ 'field' => 'query.parameter_exists', 'operator' => 'exists', 'parameter' => 's' ],
							[ 'field' => 'query.parameter_length', 'operator' => 'greater_than', 'parameter' => 's', 'value' => 120 ],
						],
					],
				],
			],
		];
	}

	/** @return array{label: string, rule: array<string, mixed>}|null */
	public static function get( string $key ): ?array {
		return self::all()[ $key ] ?? null;
	}
}
