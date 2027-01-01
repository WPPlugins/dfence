<?php
/**
 * Bot/consistency signals (PRD FR-03, Basic mode tier).
 * Multi-signal, never single-factor: missing UA/referrer/JS are
 * weak alone (PRD forbids blocking on them) and score low;
 * scripted-client UA + missing browser headers + duplicate-param
 * abuse combine. Verified crawlers/browsers signal NEGATIVELY
 * (reduce risk) via the scorer, handled in RiskScorer catalog.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

use Dfence\Http\RequestContext;

final class BotDetector implements DetectorInterface {

	public function id(): string {
		return 'detector.bot';
	}

	public function supports( RequestContext $request ): bool {
		return true;
	}

	public function inspect( RequestContext $request ): DetectionResult {
		$result = new DetectionResult();
		$ua     = (string) ( $request->headers['user-agent'] ?? '' );

		if ( 'missing' === $request->userAgentClass ) {
			$result->add( 'bot.ua_missing', 8, 'missing_user_agent' );
		}
		if ( 'http_client' === $request->userAgentClass ) {
			$result->add( 'bot.http_client_ua', 15, 'scripted_client_ua' );
		}
		if ( 'bot_claimed' === $request->userAgentClass ) {
			// Claimed is not verified; unverified bot claims are neutral
			// until CrawlerVerifier (pipeline) resolves them.
			$result->add( 'bot.ua_claimed', 5, 'unverified_bot_claim' );
		}

		// Header consistency: browser_like UA without any Accept header
		// is unusual for real browsers.
		if ( 'browser_like' === $request->userAgentClass && ! isset( $request->headers['accept'] ) ) {
			$result->add( 'bot.browser_no_accept', 10, 'browser_ua_without_accept' );
		}

		// Duplicate-parameter floods (scanner shape).
		$maxDup = 0;
		foreach ( $request->queryParams as $values ) {
			$maxDup = max( $maxDup, count( $values ) );
		}
		if ( $maxDup >= 4 ) {
			$result->add( 'bot.duplicate_flood', 15, 'duplicate_parameter_flood' );
		} elseif ( $maxDup >= 2 ) {
			$result->add( 'bot.duplicate_param', 5, 'duplicate_parameter' );
		}

		// Encoded traversal bytes in raw UA (scanner leftovers).
		if ( str_contains( $ua, '..' ) || str_contains( $ua, '%2e' ) || str_contains( $ua, '%2E' ) ) {
			$result->add( 'bot.ua_traversal', 20, 'traversal_in_user_agent' );
		}

		return $result;
	}
}
