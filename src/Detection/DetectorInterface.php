<?php
/**
 * Detector contract (ARCHITECTURE §4): pure inspection of the
 * immutable RequestContext. Detectors return signals only — they
 * never emit responses, mutate globals, terminate requests, or
 * write to storage. The RiskScorer combines signals; the
 * PolicyEngine decides; the ResponseEmitter renders.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

interface DetectorInterface {

	/** Stable signal prefix for this detector (e.g. "detector.xss"). */
	public function id(): string;

	/** Cheap applicability gate; false skips inspection entirely. */
	public function supports( RequestContext $request ): bool;

	/**
	 * @return DetectionResult Zero or more signals.
	 */
	public function inspect( RequestContext $request ): DetectionResult;
}
