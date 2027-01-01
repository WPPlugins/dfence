<?php
/**
 * Production DNS resolver (dns_get_record). Failures return empty.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

final class NativeDnsResolver implements DnsResolver {

	public function ptr( string $ip ): array {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return [];
		}
		$records = @dns_get_record( $ip, DNS_PTR ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- DNS failure is an expected empty result.
		if ( ! is_array( $records ) ) {
			return [];
		}
		$out = [];
		foreach ( $records as $record ) {
			if ( isset( $record['target'] ) && is_string( $record['target'] ) ) {
				$out[] = rtrim( $record['target'], '.' );
			}
		}
		return $out;
	}

	public function forward( string $hostname ): array {
		$records = @dns_get_record( $hostname, DNS_A + DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- as above.
		if ( ! is_array( $records ) ) {
			return [];
		}
		$out = [];
		foreach ( $records as $record ) {
			if ( isset( $record['ip'] ) && is_string( $record['ip'] ) ) {
				$out[] = $record['ip'];
			}
			if ( isset( $record['ipv6'] ) && is_string( $record['ipv6'] ) ) {
				$out[] = $record['ipv6'];
			}
		}
		return $out;
	}
}
