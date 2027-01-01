<?php
/**
 * RiskScorer: combines weighted signals into the 0-100 score
 * (the scale DATABASE/ARCHITECTURE assumed but never defined).
 *
 * Model: sum(positive signal weights) capped, then negative signals
 * (verified browser/crawler) reduce with a floor. Diminishing
 * returns via sqrt so stacking five weak signals can't equal one
 * strong attack signature. Bands: Low 0-24, Guarded 25-49,
 * Elevated 50-74, High 75-100. Thresholds are PolicyEngine policy,
 * not scorer constants — the scorer only produces the number.
 *
 * @package Dfence\Firewall
 */

declare(strict_types=1);

namespace Dfence\Firewall;

final class RiskScorer {

	/** Signal ids that REDUCE risk (verified positives). */
	private const NEGATIVE = [
		'behavior.verified_browser' => 20,
		'crawler.verified'          => 35,
	];

	/**
	 * @param array<string, array{weight: int, detail?: string}|int> $signals
	 *        Signal map as produced by DetectionResult::toSignalMap()
	 *        (or Decision signals). Accepts int shorthand too.
	 * @return array{score: int, band: string, contributions: array<string, int>}
	 */
	public function score( array $signals ): array {
		$positive      = 0.0;
		$negative      = 0;
		$contributions = [];

		foreach ( $signals as $id => $value ) {
			$weight = is_array( $value ) ? (int) ( $value['weight'] ?? 0 ) : (int) $value;
			if ( isset( self::NEGATIVE[ $id ] ) ) {
				$negative += self::NEGATIVE[ $id ];
				$contributions[ $id ] = -self::NEGATIVE[ $id ];
				continue;
			}
			// Diminishing returns per signal family is overkill here;
			// global sqrt below handles stacking.
			$positive += $weight;
			$contributions[ $id ] = $weight;
		}

		// Factor 8: single weak signal (8) -> ~23 Low; two strong
		// attack signatures (95) -> ~78 High (corpus-calibrated).
		$combined = $positive <= 0 ? 0.0 : sqrt( $positive ) * 8.0;
		$score    = (int) round( max( 0.0, min( 100.0, $combined - $negative ) ) );

		return [
			'score'         => $score,
			'band'          => self::band( $score ),
			'contributions' => $contributions,
		];
	}

	public static function band( int $score ): string {
		return match ( true ) {
			$score >= 75 => 'high',
			$score >= 50 => 'elevated',
			$score >= 25 => 'guarded',
			default     => 'low',
		};
	}
}
