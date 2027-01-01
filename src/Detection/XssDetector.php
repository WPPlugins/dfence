<?php
/**
 * XSS-like payload indicators (PRD FR-07, basic tier in all editions).
 * Conservative by design: HTML/special chars alone score ZERO —
 * only active-content patterns (script tags, event-handler attributes,
 * javascript: URIs, common vectors) produce signals. Legitimate HTML
 * in content fields is user content, not an attack (TESTING §3).
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class XssDetector implements DetectorInterface {

	/** @var array<string, array{pattern: string, weight: int}> Label => regex. */
	private const PATTERNS = [
		'script_tag'        => [ 'pattern' => '/<\s*script\b/i', 'weight' => 45 ],
		'event_handler'     => [ 'pattern' => '/\bon\w+\s*=\s*["\']?[^>\s]+/i', 'weight' => 40 ],
		'javascript_uri'    => [ 'pattern' => '/\bjavascript\s*:/i', 'weight' => 40 ],
		'iframe_tag'        => [ 'pattern' => '/<\s*iframe\b/i', 'weight' => 30 ],
		'svg_onload'        => [ 'pattern' => '/<\s*svg\b[^>]*\bon\w+/i', 'weight' => 45 ],
		'img_onerror'       => [ 'pattern' => '/<\s*img\b[^>]*\bonerror/i', 'weight' => 45 ],
		'data_html'         => [ 'pattern' => '/\bdata\s*:\s*text\/html/i', 'weight' => 35 ],
		'vbscript_uri'      => [ 'pattern' => '/\bvbscript\s*:/i', 'weight' => 40 ],
		'object_embed'      => [ 'pattern' => '/<\s*(object|embed|applet)\b/i', 'weight' => 30 ],
		'alert_call'        => [ 'pattern' => '/\b(alert|prompt|confirm)\s*\(\s*["\']/i', 'weight' => 25 ],
	];

	public function id(): string {
		return 'detector.xss';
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
					$result->add( 'detector.xss.' . $label, $def['weight'], $label );
				}
			}
		}
		return $result;
	}
}
