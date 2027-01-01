<?php
/**
 * Bounded rule matcher over the immutable RequestContext.
 * Free fields: path/method/query/source/client. The `regex`
 * operator is Premium (M10): evaluated only when the premium class
 * exists (premium build) AND the entitlement facade allows it;
 * otherwise the condition never matches (safe direction — a regex
 * rule can never silently become allow-by-omission on Free; the
 * validator flags requires_pro at save time).
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

use Dfence\Firewall\TrustedProxyResolver;
use Dfence\Http\RequestContext;
use Dfence\Licensing\EntitlementService;

final class RuleMatcher {

	/** @var null|callable(string, string): bool Premium evaluator (injected; absent = regex never matches). */
	private $regexEvaluator = null;

	public function __construct(
		private readonly ?EntitlementService $entitlements = null,
	) {}

	/** @param callable(string, string): bool $evaluator */
	public function setRegexEvaluator( callable $evaluator ): void {
		$this->regexEvaluator = $evaluator;
	}

	/**
	 * @param array<string, mixed> $group
	 * @param array<string, mixed> $signals  Detector/behavior signal map (Pro fields).
	 * @param bool                 $verified True when the request carries a valid challenge cookie.
	 */
	public function matches( array $group, RequestContext $request, array $signals = [], bool $verified = false ): bool {
		$operator   = strtoupper( (string) ( $group['operator'] ?? 'AND' ) );
		$conditions = $group['conditions'] ?? [];
		if ( ! is_array( $conditions ) || [] === $conditions ) {
			return false;
		}
		// Short-circuit: AND exits on first false, OR on first true.
		// Identical semantics; the no-match path (dominant at scale)
		// usually fails on condition 1.
		$isOr = 'OR' === $operator;
		foreach ( $conditions as $condition ) {
			if ( ! is_array( $condition ) ) {
				$hit = false;
			} else {
				$hit = isset( $condition['conditions'] )
					? $this->matches( $condition, $request, $signals, $verified )
					: $this->matchesCondition( $condition, $request, $signals, $verified );
			}
			if ( $isOr && $hit ) {
				return true;
			}
			if ( ! $isOr && ! $hit ) {
				return false;
			}
		}
		return ! $isOr;
	}

	/**
	 * @param array<string, mixed> $condition
	 * @param array<string, mixed> $signals
	 */
	private function matchesCondition( array $condition, RequestContext $request, array $signals = [], bool $verified = false ): bool {
		$field    = (string) ( $condition['field'] ?? '' );
		$operator = (string) ( $condition['operator'] ?? '' );
		$value    = $condition['value'] ?? null;
		$param    = isset( $condition['parameter'] ) && is_string( $condition['parameter'] )
			? $condition['parameter']
			: null;

		$actual = $this->resolveField( $field, $param, $request, $signals, $verified );

		return match ( $operator ) {
			'exists'        => null !== $actual,
			'not_exists'    => null === $actual,
			'equals'        => $this->equals( $actual, $value ),
			'not_equals'    => ! $this->equals( $actual, $value ),
			'contains'      => null !== $actual && str_contains( $this->asString( $actual ), $this->asString( $value ) ),
			'not_contains'  => null === $actual || ! str_contains( $this->asString( $actual ), $this->asString( $value ) ),
			'starts_with'   => null !== $actual && str_starts_with( $this->asString( $actual ), $this->asString( $value ) ),
			'ends_with'     => null !== $actual && str_ends_with( $this->asString( $actual ), $this->asString( $value ) ),
			'greater_than'  => $this->numeric( $actual ) > $this->numeric( $value ),
			'less_than'     => $this->numeric( $actual ) < $this->numeric( $value ),
			'in'            => is_array( $value ) && null !== $actual && in_array( $this->asString( $actual ), array_map( fn ( $v ): string => $this->asString( $v ), $value ), true ),
			'not_in'        => ! ( is_array( $value ) && null !== $actual && in_array( $this->asString( $actual ), array_map( fn ( $v ): string => $this->asString( $v ), $value ), true ) ),
			'glob'          => null !== $actual && $this->globMatch( $this->asString( $value ), $this->asString( $actual ) ),
			'regex'         => null !== $actual && $this->regexMatches( $this->asString( $value ), $this->asString( $actual ) ),
			default         => false,
		};
	}

	/**
	 * @param array<string, mixed> $signals
	 * @return string|int|float|bool|array<int, string>|null
	 */
	/** Pro-field → entitlement key map (FREEMIUM §3.2). */
	private const PRO_FIELD_KEYS = [
		'header'                      => 'rules.field.header',
		'behavior.request_rate'       => 'rules.field.behavior',
		'behavior.challenge_state'    => 'rules.field.behavior',
		'behavior.verified_browser'   => 'rules.field.behavior',
		'detector.signal'             => 'rules.field.detector_signal',
		'country.code'                => 'rules.field.country',
	];

	/**
	 * Entitlement gate for Pro fields: when a facade is injected and
	 * denies the field's key, the field resolves to null (never
	 * matches) — mirroring regexMatches(). A null facade (legacy
	 * test construction) keeps the historical ungated behaviour.
	 */
	private function proFieldAllowed( string $field ): bool {
		if ( null === $this->entitlements ) {
			return true;
		}
		$key = self::PRO_FIELD_KEYS[ $field ] ?? null;
		return null === $key || $this->entitlements->can( $key );
	}

	private function resolveField( string $field, ?string $param, RequestContext $request, array $signals = [], bool $verified = false ): mixed {
		if ( isset( self::PRO_FIELD_KEYS[ $field ] ) && ! $this->proFieldAllowed( $field ) ) {
			return null;
		}
		return match ( $field ) {
			'path'                        => $request->path,
			'method'                      => $request->method,
			'source.class'                => $request->sourceClass,
			'client.ip'                   => $request->clientIp,
			'client.cidr'                 => null !== $param && TrustedProxyResolver::ipInRange( $request->clientIp, $param ),
			'query.parameter_exists'      => null !== $param && isset( $request->queryParams[ $param ] ),
			'query.parameter_value'       => null !== $param ? ( $request->queryParams[ $param ][0] ?? null ) : null,
			'query.parameter_length'      => null !== $param ? strlen( $request->queryParams[ $param ][0] ?? '' ) : null,
			'query.parameter_count'       => null !== $param ? count( $request->queryParams[ $param ] ?? [] ) : null,
			'query.duplicate_parameter'   => null !== $param ? count( $request->queryParams[ $param ] ?? [] ) > 1 : null,
			// Pro fields (matrix §3.2). Free validates them with
			// requires_pro and simply never resolves them (safe).
			'header'                      => null !== $param ? ( $request->headers[ strtolower( $param ) ] ?? null ) : null,
			'behavior.request_rate'       => $signals['behavior.request_rate'] ?? null,
			'behavior.challenge_state'    => $verified ? 'verified' : 'unverified',
			'behavior.verified_browser'   => $verified,
			'detector.signal'             => null !== $param ? ( array_key_exists( $param, $signals ) ? true : null ) : null,
			// Pro (0.5.0): resolved locally by RequestFactory from the
			// bundled GeoIP table. '' for unknown/private/IPv6.
			'country.code'                => '' !== $request->countryCode ? $request->countryCode : null,
			default                       => null,
		};
	}

	private function equals( mixed $actual, mixed $value ): bool {
		if ( is_bool( $actual ) || is_bool( $value ) ) {
			return (bool) $actual === (bool) $value;
		}
		if ( is_int( $actual ) || is_numeric( $actual ) ) {
			return $this->numeric( $actual ) === $this->numeric( $value );
		}
		return null !== $actual && $this->asString( $actual ) === $this->asString( $value );
	}

	private function numeric( mixed $value ): float {
		return is_numeric( $value ) ? (float) $value : 0.0;
	}

	private function asString( mixed $value ): string {
		if ( is_bool( $value ) ) {
			return $value ? '1' : '0';
		}
		if ( is_scalar( $value ) ) {
			return (string) $value;
		}
		return '';
	}

	/**
	 * Regex evaluation (every edition; the evaluator is bounded).
	 * Any failure = no match (never throws, never allows-by-omission).
	 */
	private function regexMatches( string $pattern, string $subject ): bool {
		if ( null === $this->regexEvaluator ) {
			return false;
		}
		return (bool) ( $this->regexEvaluator )( $pattern, $subject );
	}

	private function globMatch( string $pattern, string $subject ): bool {
		// Bounded glob -> regex: escape literals, * -> .*, ? -> .
		$regex = '#^' . str_replace(
			[ '\\*', '\\?' ],
			[ '.*', '.' ],
			preg_quote( $pattern, '#' )
		) . '$#';
		return 1 === preg_match( $regex, $subject );
	}
}
