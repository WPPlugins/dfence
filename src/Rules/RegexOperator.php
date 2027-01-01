<?php
/**
 * Bounded regex operator (RULE-ENGINE §10).
 *
 * Bounded execution honesty: PHP PCRE has no hard time limit.
 * Mitigations applied here:
 *  - pattern length cap (200 chars) and subject cap (1024 bytes —
 *    inspection text is already bounded upstream);
 *  - nested-quantifier heuristic rejects classic catastrophic shapes
 *    ((x+)+, (x*)*, (a+)+$ style);
 *  - invalid patterns fail CLOSED (no match), never throw.
 * Admins are trusted to write patterns, but a pathological pattern
 * must degrade to "no match", never a hung request.
 *
 * @package Dfence\Rules
 */

declare(strict_types=1);

namespace Dfence\Rules;

final class RegexOperator {

	public const MAX_PATTERN_BYTES = 200;
	public const MAX_SUBJECT_BYTES = 1024;

	public static function matches( string $pattern, string $subject ): bool {
		if ( strlen( $pattern ) > self::MAX_PATTERN_BYTES || '' === $pattern ) {
			return false;
		}
		if ( strlen( $subject ) > self::MAX_SUBJECT_BYTES ) {
			$subject = substr( $subject, 0, self::MAX_SUBJECT_BYTES );
		}
		if ( self::looksCatastrophic( $pattern ) ) {
			return false;
		}
		// Anchor-free search semantics like other string operators:
		// pattern is matched anywhere unless the admin anchors it.
		$result = @preg_match( '#' . str_replace( '#', '\\#', $pattern ) . '#i', $subject ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.PHP.DevelopmentFunctions.error_log_trigger_error -- invalid pattern must fail closed, not warn into logs.
		return 1 === $result;
	}

	/**
	 * Heuristic guard against exponential-backtracking shapes:
	 * a quantifier directly applied to a group that itself ends in a
	 * quantifier, e.g. (a+)+, (a*)*, (x|y+)+. Heuristic, not proof —
	 * combined with the length/subject caps it bounds worst cases
	 * for the pattern sizes admins realistically write.
	 */
	public static function looksCatastrophic( string $pattern ): bool {
		return 1 === preg_match( '/\([^)]*[+*?][^)]*\)\s*[+*]/', $pattern );
	}
}
