<?php
/**
 * No-lookup DNS resolver: used when verified-crawler checking is turned
 * off in Settings. Every lookup returns empty, so a bot-claimed visitor
 * is never verified as a crawler (it is still treated as a normal
 * bot-claimed signal) and no DNS query ever leaves the server.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

final class NullDnsResolver implements DnsResolver {

	public function ptr( string $ip ): array {
		return [];
	}

	public function forward( string $hostname ): array {
		return [];
	}
}
