<?php
/**
 * Rule management service (M7): create/update/delete/enable,
 * simulation, import/export. All mutations pass RuleValidator +
 * entitlement caps BEFORE persistence. Simulation evaluates a
 * sanitized sample context through the real PolicyEngine — it
 * never executes routes or replays requests (RULE-ENGINE §9).
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

use Dfence\Firewall\PolicyEngine;
use Dfence\Http\RequestContext;
use Dfence\Licensing\EntitlementService;

final class RuleService {

	public const EXPORT_VERSION = 1;

	public function __construct(
		private readonly RuleRepository $repository,
		private readonly RuleValidator $validator,
		private readonly EntitlementService $entitlements,
		private readonly PolicyEngine $policy,
	) {}

	/**
	 * @param array<string, mixed> $data Decoded rule payload.
	 * @return array{ok: bool, errors: string[], requires_pro: bool, uuid: string}
	 */
	public function create( array $data ): array {
		$validation = $this->validator->validate( $data );
		if ( ! $validation['ok'] ) {
			return [ 'ok' => false, 'errors' => $validation['errors'], 'requires_pro' => $validation['requires_pro'], 'uuid' => '' ];
		}
		$cap = $this->entitlements->limit( 'rules.max_count' );
		if ( null !== $cap && $this->repository->count() >= $cap ) {
			return [
				'ok'           => false,
				'errors'       => [ sprintf( 'Rule limit reached (%d on this edition). Disable or delete a rule, or upgrade.', $cap ) ],
				'requires_pro' => true,
				'uuid'         => '',
			];
		}
		if ( $validation['requires_pro'] ) {
			$data['meta'] = isset( $data['meta'] ) && is_array( $data['meta'] ) ? $data['meta'] : [];
			$data['meta']['requires_pro'] = true;
		}
		$rule = $this->fromPayload( $data, self::newUuid() );
		$saved = $this->repository->insert( $rule );
		return [ 'ok' => $saved, 'errors' => $saved ? [] : [ 'Could not save the rule.' ], 'requires_pro' => $validation['requires_pro'], 'uuid' => $rule->uuid ];
	}

	/**
	 * @param array<string, mixed> $data
	 * @return array{ok: bool, errors: string[], requires_pro: bool}
	 */
	public function update( string $uuid, array $data ): array {
		$existing = $this->repository->find( $uuid );
		if ( null === $existing ) {
			return [ 'ok' => false, 'errors' => [ 'Rule not found.' ], 'requires_pro' => false ];
		}
		$validation = $this->validator->validate( $data );
		if ( ! $validation['ok'] ) {
			return [ 'ok' => false, 'errors' => $validation['errors'], 'requires_pro' => $validation['requires_pro'] ];
		}
		if ( $validation['requires_pro'] ) {
			$data['meta'] = isset( $data['meta'] ) && is_array( $data['meta'] ) ? $data['meta'] : [];
			$data['meta']['requires_pro'] = true;
		}
		$rule  = $this->fromPayload( $data, $uuid );
		$saved = $this->repository->update( $rule );
		return [ 'ok' => $saved, 'errors' => $saved ? [] : [ 'Could not save the rule.' ], 'requires_pro' => $validation['requires_pro'] ];
	}

	/**
	 * Validate a payload without persisting (used to preflight a bulk
	 * import before writing anything).
	 *
	 * @param array<string, mixed> $data
	 * @return array{ok: bool, errors: string[], requires_pro: bool}
	 */
	public function validateOnly( array $data ): array {
		return $this->validator->validate( $data );
	}

	public function delete( string $uuid ): bool {
		return $this->repository->delete( $uuid );
	}

	public function setEnabled( string $uuid, bool $enabled ): bool {
		return $this->repository->setEnabled( $uuid, $enabled );
	}

	public function setDryRun( string $uuid, bool $dryRun ): bool {
		return $this->repository->setDryRun( $uuid, $dryRun );
	}

	/**
	 * Clone a rule: new UUID, name prefixed, DISABLED + dry-run forced.
	 * Never preserves enforcement state.
	 *
	 * @return array{ok: bool, errors: string[], uuid: string}
	 */
	public function duplicate( string $uuid ): array {
		$source = $this->repository->find( $uuid );
		if ( null === $source ) {
			return [ 'ok' => false, 'errors' => [ 'Rule not found.' ], 'uuid' => '' ];
		}
		$payload = [
			'name'     => 'Copy of ' . substr( $source->name, 0, 181 ),
			'action'   => $source->action,
			'enabled'  => false,
			'priority' => $source->priority,
			'dry_run'  => true,
			'match'    => $source->conditions,
			'meta'     => $source->meta,
		];
		$result = $this->create( $payload );
		return [ 'ok' => $result['ok'], 'errors' => $result['errors'], 'uuid' => $result['uuid'] ];
	}

	/** Record a live match (called by pipeline tail via Bootstrap in M7+). */
	public function recordMatch( string $uuid, int $now ): void {
		$this->repository->recordMatch( $uuid, $now );
	}

	/**
	 * Simulate: run the PolicyEngine against a sanitized sample
	 * context. Deterministic, side-effect free (no logging, no
	 * route execution, no storage writes).
	 *
	 * @param array<string, mixed> $sample Partial context fields:
	 *   path, method, query (assoc of string|string[]), source_class,
	 *   client_ip, headers (assoc), signals (assoc of detector/behavior
	 *   signal ids), verified (bool — simulates a valid challenge cookie).
	 * @return array{action: string, reason: string, matched: string[], dry_run: bool, trace: array<string, mixed>}
	 */
	public function simulate( array $sample, array $rulesToTest ): array {
		$context  = $this->sampleContext( $sample );
		$signals  = [];
		if ( isset( $sample['signals'] ) && is_array( $sample['signals'] ) ) {
			foreach ( $sample['signals'] as $id => $value ) {
				if ( is_string( $id ) && ( is_scalar( $value ) || null === $value ) ) {
					$signals[ $id ] = $value;
				}
			}
		}
		if ( ! empty( $sample['verified'] ) ) {
			$signals['behavior.verified_browser'] = true;
		}
		$decision = $this->policy->decide( $context, $rulesToTest, $signals );
		return [
			'action'  => $decision->action,
			'reason'  => $decision->reasonCode,
			'matched' => $decision->matchedRuleIds,
			'dry_run' => $decision->dryRun,
			'trace'   => $decision->trace,
		];
	}

	/**
	 * Export rules as versioned JSON (single-rule Free / bulk Pro+;
	 * export shape is identical, entitlement gates *entry* counts).
	 *
	 * @param StoredRule[] $rules
	 */
	public function exportJson( array $rules ): string {
		$payload = [
			'dfence_rules_export' => self::EXPORT_VERSION,
			'rules'                    => array_map(
				static fn ( StoredRule $rule ): array => [
					'uuid'       => $rule->uuid,
					'name'       => $rule->name,
					'enabled'    => $rule->enabled,
					'priority'   => $rule->priority,
					'action'     => $rule->action,
					'dry_run'    => $rule->dryRun,
					'match'      => $rule->conditions,
					'meta'       => $rule->meta,
				],
				$rules
			),
		];
		return (string) json_encode( $payload, JSON_PRETTY_PRINT );
	}

	/**
	 * Import with full validation BEFORE any write (RULE-ENGINE §10).
	 * Invalid items are listed; valid ones import. Over-cap imports
	 * stop at the entitlement cap with a clear message.
	 *
	 * @return array{imported: int, skipped: int, errors: string[]}
	 */
	public function importJson( string $json ): array {
		if ( strlen( $json ) > 262144 ) {
			return [ 'imported' => 0, 'skipped' => 0, 'errors' => [ 'Import file too large.' ] ];
		}
		$decoded = json_decode( $json, true );
		if ( ! is_array( $decoded ) || ! isset( $decoded['rules'] ) || ! is_array( $decoded['rules'] ) ) {
			return [ 'imported' => 0, 'skipped' => 0, 'errors' => [ 'Invalid export file.' ] ];
		}
		$errors   = [];
		$imported = 0;
		$skipped  = 0;
		$cap      = $this->entitlements->limit( 'rules.max_count' );
		foreach ( $decoded['rules'] as $index => $item ) {
			if ( ! is_array( $item ) ) {
				$errors[] = sprintf( 'Item %d is not a rule object.', $index );
				$skipped++;
				continue;
			}
			// Normalize export shape back to validator shape (M14:
			// preserve name/priority/meta incl. challenge profile and
			// requires_pro — previously import dropped all of them).
			$payload = [
				'name'     => isset( $item['name'] ) && is_string( $item['name'] ) ? substr( $item['name'], 0, 191 ) : 'Untitled rule',
				'priority' => isset( $item['priority'] ) ? (int) $item['priority'] : 100,
				'action'   => $item['action'] ?? 'monitor',
				'match'    => $item['match'] ?? [],
				'meta'     => isset( $item['meta'] ) && is_array( $item['meta'] ) ? $item['meta'] : [],
			];
			if ( isset( $item['meta']['challenge'] ) && is_array( $item['meta']['challenge'] ) ) {
				// Route through fromPayload's top-level challenge handling
				// so imported profiles are re-sanitized/clamped.
				$payload['challenge'] = $item['meta']['challenge'];
			}
			$validation = $this->validator->validate( $payload );
			if ( ! $validation['ok'] ) {
				$errors[] = sprintf( 'Item %d: %s', $index, implode( ' ', $validation['errors'] ) );
				$skipped++;
				continue;
			}
			if ( null !== $cap && $this->repository->count() >= $cap ) {
				$errors[] = sprintf( 'Rule limit reached (%d). Remaining items skipped.', $cap );
				$skipped++;
				break;
			}
			$rule = $this->fromPayload( $payload, isset( $item['uuid'] ) && is_string( $item['uuid'] ) ? $item['uuid'] : self::newUuid() );
			// Imported rules always land disabled + dry-run (FR-11
			// spirit: an import must never silently enforce).
			$rule = new StoredRule( $rule->uuid, $rule->name, false, $rule->priority, $rule->action, $rule->conditions, true, $rule->meta );
			if ( $this->repository->insert( $rule ) ) {
				$imported++;
			} else {
				$errors[] = sprintf( 'Item %d could not be saved.', $index );
				$skipped++;
			}
		}
		return [ 'imported' => $imported, 'skipped' => $skipped, 'errors' => $errors ];
	}

	/** @param array<string, mixed> $data */
	private function fromPayload( array $data, string $uuid ): StoredRule {
		// json_decode() only parses: field-level sanitizing happens here,
		// at the one boundary where decoded input becomes a stored rule.
		$match = isset( $data['match'] ) && is_array( $data['match'] ) ? self::sanitizeMatch( $data['match'] ) : [];
		$meta  = isset( $data['meta'] ) && is_array( $data['meta'] ) ? self::sanitizeScalarTree( $data['meta'], 5 ) : [];
		// Advanced challenge profile lives in meta so the engine can
		// read it without re-parsing the rule payload.
		if ( isset( $data['challenge'] ) && is_array( $data['challenge'] ) && 'challenge' === ( $data['action'] ?? '' ) ) {
			$meta['challenge'] = \Dfence\Challenge\ChallengeProfile::sanitize( $data['challenge'] );
		}
		return new StoredRule(
			uuid: $uuid,
			name: isset( $data['name'] ) && is_string( $data['name'] ) ? self::cleanText( substr( $data['name'], 0, 191 ) ) : 'Untitled rule',
			enabled: (bool) ( $data['enabled'] ?? false ),
			priority: isset( $data['priority'] ) ? (int) $data['priority'] : 100,
			action: (string) ( $data['action'] ?? 'monitor' ),
			conditions: $match,
			dryRun: (bool) ( $data['dry_run'] ?? true ),
			meta: $meta,
		);
	}

	/** @param array<string, mixed> $sample */
	private function sampleContext( array $sample ): RequestContext {
		$query = [];
		if ( isset( $sample['query'] ) && is_array( $sample['query'] ) ) {
			foreach ( $sample['query'] as $name => $value ) {
				$query[ (string) $name ] = is_array( $value )
					? array_map( static fn ( $v ): string => (string) $v, $value )
					: [ (string) $value ];
			}
		}
		// Headers (M14): simulation must be able to preview header-based
		// Pro rules. Only allowlisted header names are carried over,
		// lower-cased like the live factory; values capped.
		$headers = [];
		if ( isset( $sample['headers'] ) && is_array( $sample['headers'] ) ) {
			foreach ( $sample['headers'] as $name => $value ) {
				if ( is_string( $name ) && is_string( $value ) ) {
					$lower = strtolower( trim( $name ) );
					if ( in_array( $lower, RuleSchema::HEADERS, true ) ) {
						$headers[ $lower ] = substr( $value, 0, 1024 );
					}
				}
			}
		}
		return new RequestContext(
			requestId: 'simulation',
			method: isset( $sample['method'] ) && is_string( $sample['method'] ) ? strtoupper( $sample['method'] ) : 'GET',
			path: isset( $sample['path'] ) && is_string( $sample['path'] ) ? $sample['path'] : '/',
			queryParams: $query,
			headers: $headers,
			clientIp: isset( $sample['client_ip'] ) && is_string( $sample['client_ip'] ) ? $sample['client_ip'] : '127.0.0.1',
			sourceClass: isset( $sample['source_class'] ) && is_string( $sample['source_class'] ) ? $sample['source_class'] : 'direct_or_missing',
			userAgentClass: 'browser_like',
			requestType: 'frontend',
		);
	}

	/**
	 * Sanitize a condition group recursively (bounded by the validator's
	 * depth limit, which runs before this method).
	 *
	 * @param array<string, mixed> $group
	 * @return array<string, mixed>
	 */
	private static function sanitizeMatch( array $group ): array {
		$out = [];
		foreach ( $group as $key => $value ) {
			$k = (string) $key;
			if ( 'conditions' === $k && is_array( $value ) ) {
				$out[ $k ] = array_values( array_map(
					static fn ( $item ): mixed => is_array( $item )
						? ( isset( $item['conditions'] ) ? self::sanitizeMatch( $item ) : self::sanitizeScalarTree( $item, 2 ) )
						: null,
					$value
				) );
				continue;
			}
			if ( 'operator' === $k && is_string( $value ) ) {
				$out[ $k ] = in_array( $value, [ 'AND', 'OR' ], true ) ? $value : 'AND';
				continue;
			}
			$out[ $k ] = is_array( $value ) ? self::sanitizeScalarTree( $value, 2 ) : self::sanitizeLeaf( $value );
		}
		return $out;
	}

	/**
	 * @param array<mixed> $value
	 * @return array<int|string, mixed>
	 */
	private static function sanitizeScalarTree( array $value, int $depth ): array {
		$out = [];
		foreach ( $value as $key => $item ) {
			$k = is_string( $key ) ? self::cleanText( $key ) : $key;
			if ( is_array( $item ) ) {
				$out[ $k ] = $depth > 0 ? self::sanitizeScalarTree( $item, $depth - 1 ) : null;
			} elseif ( is_bool( $item ) || is_int( $item ) || is_float( $item ) || null === $item ) {
				$out[ $k ] = $item;
			} else {
				$out[ $k ] = self::sanitizeLeaf( $item );
			}
		}
		return $out;
	}

	/** @param mixed $value */
	private static function sanitizeLeaf( mixed $value ): string|int|float|bool|null {
		if ( is_string( $value ) ) {
			return self::cleanText( substr( $value, 0, RuleSchema::MAX_VALUE_BYTES ) );
		}
		return is_scalar( $value ) ? $value : null;
	}

	private static function cleanText( string $value ): string {
		if ( ! function_exists( 'sanitize_text_field' ) ) {
			// WP-free unit tests only; the runtime is always WordPress.
			return (string) preg_replace( '/[\x00-\x1F\x7F]/', '', $value );
		}
		return sanitize_text_field( wp_check_invalid_utf8( $value, true ) );
	}

	private static function newUuid(): string {
		$bytes      = random_bytes( 16 );
		$bytes[6]   = chr( ( ord( $bytes[6] ) & 0x0F ) | 0x40 );
		$bytes[8]   = chr( ( ord( $bytes[8] ) & 0x3F ) | 0x80 );
		$hex        = bin2hex( $bytes );
		return substr( $hex, 0, 8 ) . '-' . substr( $hex, 8, 4 ) . '-' . substr( $hex, 12, 4 )
			. '-' . substr( $hex, 16, 4 ) . '-' . substr( $hex, 20, 12 );
	}
}
