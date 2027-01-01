<?php
/**
 * Command injection indicators (PRD FR-07, basic tier).
 * Requires shell metacharacter + command structure (either/or with
 * pipes/backticks/substitution); bare semicolons or a lone "|" in
 * prose score zero. Conservative by design.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class CommandInjectionDetector implements DetectorInterface {

	/** @var array<string, array{pattern: string, weight: int}> */
	private const PATTERNS = [
		'pipe_command'      => [ 'pattern' => '/\|\s*(cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|python|perl)\b/i', 'weight' => 50 ],
		'semicolon_command' => [ 'pattern' => '/;\s*(cat|ls|id|whoami|uname|curl|wget|bash|sh)\b/i', 'weight' => 45 ],
		'quote_chain'       => [ 'pattern' => '/["\']\s*(;|&&|\|\|)\s*(cat|ls|id|whoami|bash|sh|curl|wget)\b/i', 'weight' => 50 ],
		'backtick_exec'     => [ 'pattern' => '/`[^`]{1,64}`/', 'weight' => 35 ],
		'substitution'      => [ 'pattern' => '/\$\([^)]{1,64}\)/', 'weight' => 40 ],
		'shell_path'        => [ 'pattern' => '#/(bin|usr/bin|usr/sbin)/(ba)?sh\b#i', 'weight' => 45 ],
		'and_command'       => [ 'pattern' => '/&&\s*(cat|ls|id|whoami|curl|wget|bash|sh)\b/i', 'weight' => 45 ],
		'powershell'        => [ 'pattern' => '/\bpowershell(\.exe)?\b.*(-enc|-command|-c)\b/i', 'weight' => 45 ],
	];

	public function id(): string {
		return 'detector.command_injection';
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
					$result->add( 'detector.command_injection.' . $label, $def['weight'], $label );
				}
			}
		}
		return $result;
	}
}
