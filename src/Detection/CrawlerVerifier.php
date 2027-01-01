<?php
/**
 * Verified-crawler check via forward-confirmed reverse DNS (FCrDNS):
 *   1. PTR lookup on the client IP must return a hostname in a known
 *      crawler suffix (e.g. *.googlebot.com, *.search.msn.com).
 *   2. Forward lookup of that hostname must resolve BACK to the
 *      same IP (forward confirmation kills PTR-only spoofing).
 * A UA string alone never verifies (FR-06 / TESTING.md §6).
 * Resolver is injected: production uses dns_get_record; tests fake it.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

final class CrawlerVerifier {

	/** @var array<string, string[]> Crawler name => PTR suffix allowlist. */
	private const SUFFIXES = [
		'googlebot'    => [ '.googlebot.com', '.google.com' ],
		'bingbot'      => [ '.search.msn.com', '.bing.com' ],
		'yandexbot'    => [ '.yandex.com', '.yandex.net' ],
		'duckduckbot'  => [ '.duckduckgo.com' ],
		'baiduspider'  => [ '.baidu.com', '.baidu.jp' ],
	];

	public function __construct(
		private readonly DnsResolver $dns,
	) {}

	/**
	 * Returns the verified crawler name, or null. Cached by caller;
	 * this method itself is a pure two-lookup check.
	 */
	public function verify( string $ip, string $userAgentClass ): ?string {
		if ( 'bot_claimed' !== $userAgentClass || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return null;
		}
		foreach ( $this->dns->ptr( $ip ) as $hostname ) {
			$name = $this->crawlerForHost( $hostname );
			if ( null === $name ) {
				continue;
			}
			// Forward confirmation: hostname must resolve back to $ip.
			foreach ( $this->dns->forward( $hostname ) as $forwardIp ) {
				if ( hash_equals( $ip, $forwardIp ) ) {
					return $name;
				}
			}
		}
		return null;
	}

	private function crawlerForHost( string $hostname ): ?string {
		$host = strtolower( $hostname );
		foreach ( self::SUFFIXES as $name => $suffixes ) {
			foreach ( $suffixes as $suffix ) {
				if ( str_ends_with( $host, $suffix ) ) {
					return $name;
				}
			}
		}
		return null;
	}
}
