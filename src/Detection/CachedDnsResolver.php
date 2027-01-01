<?php
/**
 * Transient-cached DNS resolver (production wiring for CrawlerVerifier).
 * Without this, every bot-claimed request paid two uncached DNS
 * lookups inside the request path — a latency and outage risk.
 * Positive verdicts cache for an hour; negative/empty results for
 * five minutes so a crawler that appears later is not blocked from
 * verification. WP-free environments (unit tests) fall through to
 * the inner resolver unchanged.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

final class CachedDnsResolver implements DnsResolver {

	private const PREFIX      = 'dfence_dns_';
	private const TTL_HIT     = 3600;
	private const TTL_MISS    = 300;

	public function __construct(
		private readonly DnsResolver $inner,
	) {}

	public function ptr( string $ip ): array {
		$inner = $this->inner;
		return $this->cached( 'ptr_' . $ip, static fn (): array => $inner->ptr( $ip ) );
	}

	public function forward( string $hostname ): array {
		$inner = $this->inner;
		$host  = strtolower( $hostname );
		return $this->cached( 'fwd_' . $host, static fn (): array => $inner->forward( $host ) );
	}

	/**
	 * @param callable(): string[] $lookup
	 * @return string[]
	 */
	private function cached( string $suffix, callable $lookup ): array {
		$key = self::PREFIX . md5( $suffix );
		if ( function_exists( 'get_transient' ) ) {
			$hit = get_transient( $key );
			if ( is_array( $hit ) ) {
				return array_values( array_filter( $hit, 'is_string' ) );
			}
		}
		$result = $lookup();
		if ( function_exists( 'set_transient' ) ) {
			set_transient( $key, $result, [] === $result ? self::TTL_MISS : self::TTL_HIT );
		}
		return $result;
	}
}
