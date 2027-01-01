<?php
/**
 * Controlled enforcement responses (M4). The ONLY place enforcement
 * renders: ONE 403 for block, 429+Retry-After for rate limit, JSON
 * for REST/API clients, calm HTML for browsers. Neutral copy: reason
 * class words + a safe request reference; NEVER scores, rule names,
 * thresholds, payloads, or tokens (UI-UX §8). Detectors and the
 * PolicyEngine never emit — they return Decision data only.
 *
 * Termination: production emitter calls wp_die() after sending;
 * injectable $die callable keeps unit tests WP-free.
 *
 * @package Dfence\Http
 */

declare(strict_types=1);

namespace Dfence\Http;

use Dfence\Challenge\AdaptiveDifficulty;
use Dfence\Challenge\ChallengeManager;
use Dfence\Challenge\ChallengePage;
use Dfence\Firewall\Decision;

final class ResponseEmitter {

	private ?ChallengeManager $challenges = null;
	private ?AdaptiveDifficulty $adaptive = null;

	/** @var array<string, mixed> Trail of the most recent adaptive adjustment. */
	public array $lastAdaptiveTrail = [];

	/** Public CAPTCHA site key (never a secret) for widget rendering. */
	public string $captchaSiteKey = '';

	/** Wire the challenge issuer (M5); unset = CHALLENGE renders as 403. */
	public function setChallengeManager( ChallengeManager $manager ): void {
		$this->challenges = $manager;
	}

	/** Wire adaptive difficulty (Pro); unset = fixed profile difficulty. */
	public function setAdaptiveDifficulty( AdaptiveDifficulty $adaptive ): void {
		$this->adaptive = $adaptive;
	}

	/** @var callable(string, int, array<string, string>): void */
	private $sender;

	/** @var callable(string): void */
	private $terminator;

	/**
	 * @param null|callable(string, int, array<string, string>): void $sender
	 *        (body, status, headers) => void. Default: real send + die.
	 * @param null|callable(string): void $terminator Receives the body
	 *        to render when terminating (tests replace this).
	 */
	public function __construct( ?callable $sender = null, ?callable $terminator = null ) {
		// Production default: sender emits HEADERS ONLY; the terminator
		// owns body output exactly once. (M4 original echoed in both,
		// double-rendering inside wp_die — caught by live smoke test.)
		$this->sender = $sender ?? static function ( string $body, int $status, array $headers ): void {
			foreach ( $headers as $name => $value ) {
				header( $name . ': ' . $value, true, $status );
			}
			unset( $body );
		};
		// Bodies here are COMPLETE documents (HTML pages) or JSON
		// envelopes — echo + exit is correct. wp_die() would nest a
		// full <html> page inside its message wrapper (live smoke
		// test caught this). Body is built in this class from fixed
		// strings + escaped refs; never raw request data.
		$this->terminator = $terminator ?? static function ( string $body ): void {
			echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- see above.
			exit;
		};
	}

	/** True when this decision should short-circuit the request. */
	public function shouldEnforce( Decision $decision, RequestContext $request ): bool {
		if ( $decision->dryRun ) {
			return false;
		}
		// Admin safeguard duplicated at emission (defense in depth):
		// PolicyEngine already dry-runs these, but the emitter refuses
		// independently so a wiring mistake cannot lock admins out.
		if ( \Dfence\Firewall\PolicyEngine::isEnforcementExemptRequest( $request ) ) {
			return false;
		}
		return in_array( $decision->effectiveAction(), Decision::ENFORCING, true );
	}

	/**
	 * Emit the enforcement response and terminate.
	 * Callers (pipeline tail) invoke only when shouldEnforce() is true.
	 */
	public function emit( Decision $decision, RequestContext $request ): void {
		$action = $decision->effectiveAction();
		$ref    = $this->safeReference( $request->requestId );
		$isRest = 'rest' === $request->requestType;

		if ( Decision::RATE_LIMIT === $action ) {
			$retry = max( 1, $decision->retryAfter ?? 60 );
			if ( $isRest ) {
				$body    = (string) json_encode( [
					'code'        => 'dfence_rate_limited',
					'message'     => 'Too many requests. Please retry later.',
					'retry_after' => $retry,
					'reference'   => $ref,
				] );
				$headers = [ 'Content-Type' => 'application/json', 'Retry-After' => (string) $retry, 'Cache-Control' => 'no-store' ];
				( $this->sender )( $body, 429, $headers );
				( $this->terminator )( $body );
				return;
			}
			$body    = $this->html( 'Too many requests', 'This site is receiving too many requests right now. Please wait a bit and try again.', $retry, $ref );
			$headers = [ 'Content-Type' => 'text/html; charset=UTF-8', 'Retry-After' => (string) $retry, 'Cache-Control' => 'no-store, private' ];
			( $this->sender )( $body, 429, $headers );
			( $this->terminator )( $body );
			return;
		}

		// CHALLENGE: issue a one-time challenge and render the page.
		// REST clients get a structured code (they never receive HTML
		// challenges unless explicitly configured, RATE-LIMITING §7).
		if ( Decision::CHALLENGE === $action ) {
			if ( $isRest || null === $this->challenges ) {
				$body    = (string) json_encode( [
					'code'      => 'dfence_challenge_required',
					'message'   => 'Browser verification is required for this request.',
					'reference' => $ref,
				] );
				$headers = [ 'Content-Type' => 'application/json', 'Cache-Control' => 'no-store' ];
				( $this->sender )( $body, 403, $headers );
				( $this->terminator )( $body );
				return;
			}
			$host      = $this->challenges->hostOf( $request );
			$profile   = $decision->challenge;
			if ( null !== $this->adaptive ) {
				$base   = (int) ( $profile['difficulty_bits'] ?? 12 );
				$step   = $this->adaptive->observe( $host . '|' . $request->path, $profile, $base );
				$profile = $step['challenge'];
				// Expose the adjustment for callers/tests that capture
				// the rendered challenge difficulty; the decision log is
				// written before emission, so the trail is retained here.
				$this->lastAdaptiveTrail = $step['trail'];
			}
			$challenge = $this->challenges->issue( $host, $request->path, $profile );
			$body      = ChallengePage::render(
				$challenge,
				[
					'site_name'        => $host !== '' ? $host : 'this site',
					'captcha_site_key' => $this->captchaSiteKey,
				]
			);
			$headers   = [ 'Content-Type' => 'text/html; charset=UTF-8', 'Cache-Control' => 'no-store, private' ];
			( $this->sender )( $body, 403, $headers );
			( $this->terminator )( $body );
			return;
		}

		// BLOCK and TEMPORARY_RESTRICT render as 403.
		if ( $isRest ) {
			$body    = (string) json_encode( [
				'code'      => 'dfence_blocked',
				'message'   => 'This request was blocked.',
				'reference' => $ref,
			] );
			$headers = [ 'Content-Type' => 'application/json', 'Cache-Control' => 'no-store' ];
			( $this->sender )( $body, 403, $headers );
			( $this->terminator )( $body );
			return;
		}
		$body    = $this->html( 'This request was blocked', 'The request pattern is not allowed on this site. If you believe this is a mistake, contact the site owner and quote the reference below.', null, $ref );
		$headers = [ 'Content-Type' => 'text/html; charset=UTF-8', 'Cache-Control' => 'no-store, private' ];
		( $this->sender )( $body, 403, $headers );
		( $this->terminator )( $body );
	}

	/** Short, shareable correlation ref; contains no secrets or PII. */
	private function safeReference( string $requestId ): string {
		$clean = preg_replace( '/[^a-zA-Z0-9-]/', '', $requestId ) ?? '';
		return substr( $clean, 0, 8 ) . '-' . substr( $clean, 9, 4 );
	}

	private function html( string $title, string $message, ?int $retryAfter, string $ref ): string {
		$retryLine = null !== $retryAfter
			? '<p>Try again in about ' . $this->humanSeconds( $retryAfter ) . '.</p>'
			: '';
		// Title/message are fixed strings from this class; ref is
		// alphanumeric-only by safeReference(). No request data here.
		return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
			. '<meta name="viewport" content="width=device-width, initial-scale=1">'
			. '<title>' . $title . '</title></head><body style="font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;max-width:560px;margin:60px auto;padding:0 20px;line-height:1.55">'
			. '<h1 style="font-size:22px">' . $title . '</h1>'
			. '<p>' . $message . '</p>'
			. $retryLine
			. '<p style="color:#64748b;font-size:13px">Reference: <code>' . $ref . '</code></p>'
			. '</body></html>';
	}

	private function humanSeconds( int $seconds ): string {
		if ( $seconds < 60 ) {
			return $seconds . ' seconds';
		}
		$minutes = (int) round( $seconds / 60 );
		return 1 === $minutes ? '1 minute' : $minutes . ' minutes';
	}
}
