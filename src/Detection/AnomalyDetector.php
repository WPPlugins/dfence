<?php
/**
 * Structural anomaly signals (PRD FR-01/FR-03): oversized values,
 * excessive parameter counts, deep bracket nesting, unusual methods.
 * Weak individually by design — anomalies support scoring, they
 * never verdict alone (detectors propose, engine decides).
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class AnomalyDetector implements DetectorInterface {

	private const KNOWN_METHODS = [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS' ];

	public function id(): string {
		return 'detector.anomaly';
	}

	public function supports( RequestContext $request ): bool {
		return true;
	}

	public function inspect( RequestContext $request ): DetectionResult {
		$result   = new DetectionResult();
		$paramTotal = 0;
		$maxLen     = 0;
		$maxDepth   = 0;

		foreach ( $request->queryParams as $name => $values ) {
			$paramTotal += count( $values );
			$maxDepth = max( $maxDepth, substr_count( (string) $name, '[' ) );
			foreach ( $values as $value ) {
				$maxLen = max( $maxLen, strlen( $value ) );
			}
		}

		if ( $paramTotal >= 32 ) {
			$result->add( 'anomaly.param_count_high', 10, 'many_query_parameters' );
		}
		if ( $maxLen >= 1024 ) {
			$result->add( 'anomaly.value_oversized', 8, 'oversized_parameter_value' );
		}
		if ( $maxDepth >= 3 ) {
			$result->add( 'anomaly.deep_nesting', 10, 'deep_array_nesting' );
		}
		if ( ! in_array( $request->method, self::KNOWN_METHODS, true ) ) {
			$result->add( 'anomaly.unusual_method', 15, 'unusual_http_method' );
		}
		if ( strlen( $request->path ) >= 1024 ) {
			$result->add( 'anomaly.path_oversized', 8, 'oversized_path' );
		}

		return $result;
	}
}
