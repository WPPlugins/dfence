<?php
/**
 * DNS seam for crawler verification (injectable for tests).
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

interface DnsResolver {

	/** @return string[] Hostnames from PTR (may be empty). */
	public function ptr( string $ip ): array;

	/** @return string[] IPs from A/AAAA forward lookup (may be empty). */
	public function forward( string $hostname ): array;
}
