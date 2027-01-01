<?php
/**
 * Browser-challenge lifecycle (CHALLENGE-SYSTEM.md).
 *
 * MVP profile = lightweight JS proof-of-work with strict bounds
 * (find nonce N s.t. sha256(challengeId:N) has >= difficulty leading
 * zero bits; default 12 bits ≈ fractions of a second in JS, painful
 * for naive bots). A JS challenge is NOT human proof (§1) — it raises
 * automation cost; verified state is a signal, never a bypass.
 *
 * Verification cookie: HMAC-signed {exp, host}, HttpOnly/Secure/
 * SameSite=Lax, short-lived. Client binding is host-only by design
 * (§4 warns against IP binding: mobile relays change addresses).
 *
 * @package Dfence\Challenge
 */

declare(strict_types=1);

namespace Dfence\Challenge;

use Dfence\Http\RequestContext;
use Dfence\Support\Clock;

final class ChallengeManager {

	public const COOKIE_NAME = 'sp_verified';

	/** @param array{ttl?: int, cookie_ttl?: int, max_attempts?: int, difficulty_bits?: int} $config */
	public function __construct(
		private readonly TokenSigner $signer,
		private readonly ChallengeStore $store,
		private readonly Clock $clock,
		private readonly array $config = [],
	) {}

	/**
	 * Issue a fresh challenge for $returnTo (sanitized server-side).
	 *
	 * @param array<string, mixed> $profile Advanced profile overrides
	 *        (Pro): difficulty_bits, ttl_seconds, cookie_ttl,
	 *        max_attempts. Sanitized/clamped here regardless of caller.
	 * @return array{challenge_id: string, token: string, difficulty: int, expires_at: int}
	 */
	public function issue( string $host, string $returnTo, array $profile = [] ): array {
		$profile     = ChallengeProfile::sanitize( $profile );
		$now         = $this->clock->now();
		$ttl         = (int) ( $profile['ttl_seconds'] ?? $this->config['ttl'] ?? 300 );
		$challengeId = bin2hex( random_bytes( 16 ) );
		$difficulty  = max( 4, min( 20, (int) ( $profile['difficulty_bits'] ?? $this->config['difficulty_bits'] ?? 12 ) ) );
		$maxAttempts = max( 1, min( 10, (int) ( $profile['max_attempts'] ?? $this->config['max_attempts'] ?? 5 ) ) );
		$cookieTtl   = max( 60, min( 86400, (int) ( $profile['cookie_ttl'] ?? $this->config['cookie_ttl'] ?? 3600 ) ) );
		$captcha     = isset( $profile['captcha_provider'] ) ? CaptchaProvider::normalize( (string) $profile['captcha_provider'] ) : '';
		$method      = '' !== $captcha ? ( $profile['captcha_method'] ?? 'instead' ) : 'pow';
		if ( ! in_array( $method, [ 'instead', 'also_pow' ], true ) ) {
			$method = 'instead';
		}

		$this->store->save( $challengeId, [
			'created_at'      => $now,
			'expires_at'      => $now + $ttl,
			'attempts'        => 0,
			'consumed'        => false,
			'host'            => $host,
			'return_to'       => self::safeReturnPath( $returnTo ),
			'difficulty'      => $difficulty,
			'max_attempts'    => $maxAttempts,
			'cookie_ttl'      => $cookieTtl,
			'captcha_provider' => $captcha,
			'captcha_method'   => $method,
		], $ttl );

		$token = $this->signer->sign( [
			'cid'  => $challengeId,
			'host' => $host,
			'exp'  => $now + $ttl,
			'purp' => 'challenge',
		] );

		return [
			'challenge_id'    => $challengeId,
			'token'           => $token,
			'difficulty'      => $difficulty,
			'expires_at'      => $now + $ttl,
			'captcha_provider' => $captcha,
			'captcha_method'   => $method,
		];
	}

	/**
	 * Verify a submitted solution. On success: consumes the challenge
	 * (replay-proof), mints the verification cookie payload.
	 *
	 * @return array{ok: bool, error: string, cookie: string, return_to: string}
	 */
	/**
	 * @param string $captchaToken Provider response token ('' when none).
	 * @param null|callable(string, string, string): bool $captchaVerifier
	 *        (provider, secret, token) => verified. Used only when the
	 *        challenge was issued with a CAPTCHA provider.
	 */
	public function verify( string $token, string $nonce, string $host, string $captchaToken = '', ?callable $captchaVerifier = null, string $captchaSecret = '' ): array {
		$fail = static function ( string $error ): array {
			return [ 'ok' => false, 'error' => $error, 'cookie' => '', 'return_to' => '/' ];
		};

		$claims = $this->signer->verify( $token );
		if ( null === $claims ) {
			return $fail( 'invalid_token' );
		}
		$now = $this->clock->now();
		if ( (int) ( $claims['exp'] ?? 0 ) < $now ) {
			return $fail( 'expired' );
		}
		if ( ( $claims['host'] ?? '' ) !== $host || 'challenge' !== ( $claims['purp'] ?? '' ) ) {
			return $fail( 'host_mismatch' );
		}
		$challengeId = (string) ( $claims['cid'] ?? '' );
		$state       = '' !== $challengeId ? $this->store->load( $challengeId ) : null;
		if ( null === $state ) {
			return $fail( 'unknown_challenge' );
		}
		if ( ! empty( $state['consumed'] ) ) {
			return $fail( 'replayed' );
		}
		if ( (int) ( $state['expires_at'] ?? 0 ) < $now ) {
			$this->store->delete( $challengeId );
			return $fail( 'expired' );
		}

		$maxAttempts       = (int) ( $state['max_attempts'] ?? $this->config['max_attempts'] ?? 5 );
		$state['attempts'] = (int) ( $state['attempts'] ?? 0 ) + 1;
		if ( $state['attempts'] > $maxAttempts ) {
			$this->store->delete( $challengeId );
			return $fail( 'too_many_attempts' );
		}

		$captchaProvider = (string) ( $state['captcha_provider'] ?? '' );
		$captchaMethod   = (string) ( $state['captcha_method'] ?? 'instead' );
		$needsPow        = '' === $captchaProvider || 'also_pow' === $captchaMethod;
		if ( $needsPow && ! $this->powValid( $challengeId, $nonce, (int) ( $state['difficulty'] ?? $this->difficulty() ) ) ) {
			$this->store->update( $challengeId, $state, max( 30, (int) $state['expires_at'] - $now ) );
			return $fail( 'bad_solution' );
		}

		if ( '' !== $captchaProvider ) {
			$verified = null !== $captchaVerifier
				&& '' !== $captchaToken
				&& (bool) $captchaVerifier( $captchaProvider, $captchaSecret, $captchaToken );
			if ( ! $verified ) {
				$this->store->update( $challengeId, $state, max( 30, (int) $state['expires_at'] - $now ) );
				return $fail( 'captcha_failed' );
			}
		}

		// Success: consume first (replay), then mint cookie.
		$state['consumed'] = true;
		$this->store->update( $challengeId, $state, max( 30, (int) $state['expires_at'] - $now ) );

		$cookieTtl = max( 60, min( 86400, (int) ( $state['cookie_ttl'] ?? $this->config['cookie_ttl'] ?? 3600 ) ) );

		return [
			'ok'         => true,
			'error'      => '',
			'cookie'     => $this->mintCookie( $host, $cookieTtl ),
			'cookie_ttl' => $cookieTtl,
			'return_to'  => (string) ( $state['return_to'] ?? '/' ),
		];
	}

	/** Mint the short-lived verification cookie value (signed). */
	public function mintCookie( string $host, ?int $ttl = null ): string {
		$now = $this->clock->now();
		$ttl = null !== $ttl ? max( 60, min( 86400, $ttl ) ) : (int) ( $this->config['cookie_ttl'] ?? 3600 );
		return $this->signer->sign( [
			'host' => $host,
			'exp'  => $now + $ttl,
			'purp' => 'verified',
		] );
	}

	/** True when $cookieValue is a valid, unexpired verified cookie for $host. */
	public function isVerified( ?string $cookieValue, string $host ): bool {
		if ( null === $cookieValue || '' === $cookieValue ) {
			return false;
		}
		$claims = $this->signer->verify( $cookieValue );
		if ( null === $claims ) {
			return false;
		}
		if ( 'verified' !== ( $claims['purp'] ?? '' ) || ( $claims['host'] ?? '' ) !== $host ) {
			return false;
		}
		return (int) ( $claims['exp'] ?? 0 ) >= $this->clock->now();
	}

	/** Cookie attributes per CHALLENGE-SYSTEM §4 (Secure when HTTPS). */
	public function cookieHeader( string $value, bool $isHttps, ?int $ttl = null ): string {
		$ttl    = null !== $ttl ? max( 60, min( 86400, $ttl ) ) : (int) ( $this->config['cookie_ttl'] ?? 3600 );
		$parts  = [
			self::COOKIE_NAME . '=' . $value,
			'Path=/',
			'Max-Age=' . $ttl,
			'HttpOnly',
			'SameSite=Lax',
		];
		if ( $isHttps ) {
			$parts[] = 'Secure';
		}
		return implode( '; ', $parts );
	}

	/**
	 * Safe local return path only (§8): rejects absolute/protocol-
	 * relative URLs, control chars, backslash tricks; falls back '/'.
	 */
	public static function safeReturnPath( string $candidate ): string {
		$path = trim( $candidate );
		if ( '' === $path || ! str_starts_with( $path, '/' ) || str_starts_with( $path, '//' ) ) {
			return '/';
		}
		if ( str_contains( $path, '\\' ) || 1 === preg_match( '/[\x00-\x1F\x7F]/', $path ) ) {
			return '/';
		}
		if ( str_contains( $path, '://' ) ) {
			return '/';
		}
		// Keep only path+query; drop any fragment.
		$frag = strpos( $path, '#' );
		if ( false !== $frag ) {
			$path = substr( $path, 0, $frag );
		}
		return '' === $path ? '/' : substr( $path, 0, 2048 );
	}

	public function difficulty(): int {
		$bits = (int) ( $this->config['difficulty_bits'] ?? 12 );
		return max( 4, min( 20, $bits ) );
	}

	/** Constant-time-ish PoW check: sha256(cid:nonce) leading zero bits. */
	public function powValid( string $challengeId, string $nonce, int $difficultyBits ): bool {
		if ( '' === $nonce || strlen( $nonce ) > 32 ) {
			return false;
		}
		$hash       = hash( 'sha256', $challengeId . ':' . $nonce );
		$zeroBytes  = intdiv( $difficultyBits, 8 );
		$zeroBits   = $difficultyBits % 8;
		if ( $zeroBytes > 0 && substr( $hash, 0, $zeroBytes * 2 ) !== str_repeat( '0', $zeroBytes * 2 ) ) {
			return false;
		}
		if ( 0 === $zeroBits ) {
			return true;
		}
		$nibble = (int) hexdec( $hash[ $zeroBytes * 2 ] );
		return ( $nibble >> ( 4 - $zeroBits ) ) === 0;
	}

	/**
	 * Host header, bound before it reaches challenge state/cookie/HMAC:
	 * RequestFactory stores headers raw (classification only needs the
	 * enum results, not the string), so this is the one place the Host
	 * value is sanitized and length-capped for a security use.
	 */
	public function hostOf( RequestContext $request ): string {
		$raw  = (string) ( $request->headers['host'] ?? '' );
		$host = function_exists( 'sanitize_text_field' ) ? sanitize_text_field( $raw ) : trim( $raw );
		return substr( strtolower( (string) preg_replace( '/:\d+$/', '', $host ) ), 0, 255 );
	}
}
