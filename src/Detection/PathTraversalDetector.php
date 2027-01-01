<?php
/**
 * Path traversal indicators (PRD FR-07, all editions).
 * Operates on the inspection copy: dot-segments were collapsed by
 * the normalizer, so this detector checks the RAW segments/values
 * for traversal sequences that canonicalization may have hidden
 * (encoded dots, backslash separators, null-byte tricks, absolute
 * sensitive paths). Legitimate relative paths score zero.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class PathTraversalDetector implements DetectorInterface {

	/** @var array<string, array{pattern: string, weight: int}> */
	private const PATTERNS = [
		'dotdot_segment'    => [ 'pattern' => '#(^|[\\\\/])\.\.([\\\\/]|$)#', 'weight' => 35 ],
		'encoded_dotdot'    => [ 'pattern' => '/(%2e|‥|․){2,}/i', 'weight' => 40 ],
		'backslash_traversal' => [ 'pattern' => '#\\\\\.\.|\.\.\\\\#', 'weight' => 35 ],
		'null_byte'         => [ 'pattern' => '/%00|\x00/', 'weight' => 45 ],
		'sensitive_path'    => [ 'pattern' => '#/(etc/passwd|etc/shadow|proc/self|/\.env(\.|$)|wp-config\.php)#i', 'weight' => 50 ],
		'double_extension'  => [ 'pattern' => '/\.(php|phtml|php\d)\.[a-z0-9]+$/i', 'weight' => 30 ],
	];

	public function id(): string {
		return 'detector.path_traversal';
	}

	public function supports( RequestContext $request ): bool {
		return true;
	}

	public function inspect( RequestContext $request ): DetectionResult {
		$result = new DetectionResult();
		// Raw path + raw query values (before canonical collapse).
		$texts = array_merge(
			InspectionText::collect( $request ),
			[ $request->path ]
		);
		foreach ( $texts as $text ) {
			$decoded = InspectionText::decodeBounded( $text );
			foreach ( self::PATTERNS as $label => $def ) {
				if ( 1 === preg_match( $def['pattern'], $decoded ) ) {
					$result->add( 'detector.path_traversal.' . $label, $def['weight'], $label );
				}
			}
		}
		return $result;
	}
}
