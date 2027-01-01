<?php
/**
 * Staged detector execution (FR-01): cheap gates first (supports()),
 * each detector isolated — a throwing detector yields a signal-less
 * result for itself, never a failed request (fail-open, §7).
 * Crawler verification folds in as a negative signal here.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class DetectorRunner {

	/** @var DetectorInterface[] */
	private array $detectors;

	/** @param DetectorInterface[] $detectors */
	public function __construct(
		array $detectors,
		private readonly ?CrawlerVerifier $crawlerVerifier = null,
	) {
		$this->detectors = $detectors;
	}

	/** Default Free-tier detector stack. */
	public static function defaults( ?CrawlerVerifier $verifier = null ): self {
		return new self(
			[
				new XssDetector(),
				new SqlInjectionDetector(),
				new PathTraversalDetector(),
				new CommandInjectionDetector(),
				new BotDetector(),
				new AnomalyDetector(),
			],
			$verifier
		);
	}

	/** Run all detectors; returns merged signal map + total raw weight. */
	public function run( RequestContext $request ): DetectionResult {
		$merged = new DetectionResult();
		foreach ( $this->detectors as $detector ) {
			try {
				if ( ! $detector->supports( $request ) ) {
					continue;
				}
				$result = $detector->inspect( $request );
			} catch ( \Throwable ) {
				continue;
			}
			foreach ( $result->signals() as $signal ) {
				$merged->add( $signal['id'], $signal['weight'], $signal['detail'] );
			}
		}

		// Verified crawler: negative signal (scorer reduces risk).
		// Resolver does DNS — bounded by caller caching in Bootstrap
		// (transient-cached verdicts); never blocks a request on DNS
		// failure (verifier returns null).
		if ( null !== $this->crawlerVerifier && 'bot_claimed' === $request->userAgentClass ) {
			try {
				$name = $this->crawlerVerifier->verify( $request->clientIp, $request->userAgentClass );
			} catch ( \Throwable ) {
				$name = null;
			}
			if ( null !== $name ) {
				$merged->add( 'crawler.verified', 0, $name );
			}
		}

		return $merged;
	}
}
