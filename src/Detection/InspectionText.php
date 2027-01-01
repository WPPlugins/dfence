<?php
/**
 * Bounded inspection-text collection from a RequestContext.
 * Sources: path, query VALUES (inspection copy only — never logged),
 * selected headers, and bounded body capture (urlencoded + JSON only;
 * multipart/uploads are NEVER read — see RequestFactory).
 * Every source is size-capped; collection stops at a global budget.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class InspectionText {

	public const MAX_TOTAL_BYTES   = 16384;
	public const MAX_SOURCE_BYTES  = 4096;
	public const MAX_VALUE_BYTES   = 1024;

	/** @var string[] */
	private const HEADER_ALLOWLIST = [ 'user-agent', 'referer', 'content-type' ];

	/** @return string[] Inspection strings (bounded). */
	public static function collect( RequestContext $request ): array {
		$out   = [];
		$total = 0;
		$add   = static function ( string $value ) use ( &$out, &$total ): void {
			if ( $total >= self::MAX_TOTAL_BYTES ) {
				return;
			}
			$value = substr( $value, 0, self::MAX_SOURCE_BYTES );
			$out[] = $value;
			$total += strlen( $value );
		};

		$add( $request->path );
		foreach ( $request->queryParams as $values ) {
			foreach ( $values as $value ) {
				$add( substr( $value, 0, self::MAX_VALUE_BYTES ) );
			}
		}
		foreach ( self::HEADER_ALLOWLIST as $name ) {
			if ( isset( $request->headers[ $name ] ) ) {
				$add( (string) $request->headers[ $name ] );
			}
		}
		foreach ( $request->bodySnippets as $snippet ) {
			$add( substr( $snippet, 0, self::MAX_VALUE_BYTES ) );
		}
		return $out;
	}

	/** Decode one bounded round for matching (double-encoding reveals). */
	public static function decodeBounded( string $value ): string {
		$current = $value;
		for ( $i = 0; $i < 2; $i++ ) {
			$decoded = rawurldecode( $current );
			if ( $decoded === $current ) {
				break;
			}
			$current = $decoded;
		}
		return $current;
	}
}
