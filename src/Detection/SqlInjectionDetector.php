<?php
/**
 * SQL injection indicators (PRD FR-07, basic tier in all editions).
 * Requires SQL syntax structure (UNION SELECT, OR 1=1, SLEEP/BENCHMARK,
 * comment terminators after quotes) — SQL *words* alone never score.
 * Conservative: search queries about databases stay clean (TESTING §3).
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class SqlInjectionDetector implements DetectorInterface {

	/** @var array<string, array{pattern: string, weight: int}> */
	private const PATTERNS = [
		'union_select'      => [ 'pattern' => '/([\'"\)])\s*\bunion\b\s+(all\s+)?\bselect\b/i', 'weight' => 50 ],
		'or_tautology'      => [ 'pattern' => '/(\bor\b|\|\|)\s+["\']?\w+["\']?\s*=\s*["\']?\w+/i', 'weight' => 40 ],
		'and_tautology'     => [ 'pattern' => '/(\band\b)\s+["\']?\w+["\']?\s*=\s*["\']?\w+/i', 'weight' => 35 ],
		'time_sleep'        => [ 'pattern' => '/\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\b/i', 'weight' => 45 ],
		'quote_comment'     => [ 'pattern' => '/["\']\s*(--|#|\/\*)/', 'weight' => 30 ],
		'stacked_query'     => [ 'pattern' => '/;\s*(select|insert|update|delete|drop|alter|create)\b/i', 'weight' => 40 ],
		'information_schema' => [ 'pattern' => '/\binformation_schema\b/i', 'weight' => 40 ],
		'hex_literal'       => [ 'pattern' => '/\b0x[0-9a-f]{8,}\b/i', 'weight' => 25 ],
		'version_func'      => [ 'pattern' => '/\b(version|database|user)\s*\(/i', 'weight' => 25 ],
	];

	public function id(): string {
		return 'detector.sql_injection';
	}

	public function supports( RequestContext $request ): bool {
		return true;
	}

	public function inspect( RequestContext $request ): DetectionResult {
		$result = new DetectionResult();
		foreach ( InspectionText::collect( $request ) as $text ) {
			$decoded = InspectionText::decodeBounded( $text );
			foreach ( self::PATTERNS as $label => $def ) {
				if ( 1 === preg_match( $def['pattern'], $decoded ) ) {
					$result->add( 'detector.sql_injection.' . $label, $def['weight'], $label );
				}
			}
		}
		return $result;
	}
}
