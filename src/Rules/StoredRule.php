<?php
/**
 * In-memory rule row (mirrors dfence_rules table, DATABASE.md §2).
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

final class StoredRule {

	/**
	 * @param array<string, mixed> $conditions Validated condition/group tree.
	 * @param array<string, mixed> $meta       tags, expires_at (ISO8601|null), notes.
	 */
	public function __construct(
		public readonly string $uuid,
		public readonly string $name,
		public readonly bool $enabled,
		public readonly int $priority,
		public readonly string $action,
		public readonly array $conditions,
		public readonly bool $dryRun = true,
		public readonly array $meta = [],
		public readonly int $matchCount = 0,
		public readonly ?int $lastMatchedAt = null,
	) {}

	/** @param array<string, mixed> $row */
	public static function fromRow( array $row ): self {
		$conditions = json_decode( (string) ( $row['conditions_json'] ?? '{}' ), true );
		if ( ! is_array( $conditions ) ) {
			$conditions = [];
		}
		$meta = [];
		if ( isset( $row['details'] ) && is_array( $row['details'] ) ) {
			$meta = $row['details'];
		}
		return new self(
			uuid: (string) ( $row['rule_uuid'] ?? '' ),
			name: (string) ( $row['name'] ?? '' ),
			enabled: (bool) ( $row['enabled'] ?? false ),
			priority: (int) ( $row['priority'] ?? 100 ),
			action: (string) ( $row['action'] ?? 'monitor' ),
			conditions: $conditions,
			dryRun: (bool) ( $row['dry_run'] ?? true ),
			meta: $meta,
			matchCount: (int) ( $row['match_count'] ?? 0 ),
			lastMatchedAt: isset( $row['last_matched_at'] ) && '' !== (string) $row['last_matched_at'] && '0000-00-00 00:00:00' !== (string) $row['last_matched_at']
				? strtotime( (string) $row['last_matched_at'] ) ?: null
				: null,
		);
	}
}
