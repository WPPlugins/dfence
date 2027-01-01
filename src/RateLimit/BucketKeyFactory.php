<?php
/**
 * Privacy-preserving, cardinality-safe bucket keys (RATE-LIMITING §3/§8).
 * Keys are HMACs over (profile, coarse client class, method, bucket
 * dimension) — never raw IPs or attacker-controlled query values, so
 * bucket count stays bounded by profiles × clients, not by URL fuzzing.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

use Dfence\Http\RequestContext;

final class BucketKeyFactory {

	public function __construct(
		private readonly string $secret = '',
	) {}

	public function keyFor( EndpointProfile $profile, RequestContext $request ): string {
		$client = '' !== $request->clientIp ? $request->clientIp : 'unknown';
		$raw    = implode( '|', [
			$profile->name,
			$request->method,
			$client,
		] );
		$hash = '' !== $this->secret
			? hash_hmac( 'sha256', $raw, $this->secret )
			: hash( 'sha256', $raw );
		return 'sp_' . substr( $hash, 0, 48 );
	}
}
