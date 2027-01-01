<?php
/**
 * Offline country lookup against the bundled SPI1 binary table.
 *
 * The database is loaded lazily and kept in memory for the request;
 * lookups are a binary search over sorted IPv4 ranges. Unknown,
 * private and reserved addresses resolve to '' (unknown) and must
 * never be blocked by country rules.
 *
 * Database: DB-IP Lite (CC BY 4.0, attribution in assets/geoip/).
 * IPv4 only in v1.
 *
 * Sources are injectable for tests: construct with an explicit path
 * or with pre-parsed ranges via fromRanges().
 *
 * @package Dfence\Geo
 */

declare(strict_types=1);

namespace Dfence\Geo;

final class GeoIpCountryLookup {

	/** @var string[] Index 0 is the empty/unknown code. */
	private array $codes = [];

	/** @var array<int, array{0:int, 1:int, 2:int}> [from, to, codeIdx] */
	private array $ranges = [];

	private bool $loaded = false;

	public function __construct(
		private readonly string $path = '',
	) {}

	/**
	 * Build a lookup from in-memory ranges (tests / fixtures).
	 *
	 * @param array<int, array{0:int, 1:int, 2:string}> $ranges [from, to, ISO code]
	 */
	public static function fromRanges( array $ranges ): self {
		$lookup         = new self( '' );
		$lookup->loaded = true;
		$lookup->codes  = [ '' ];
		$index          = [];
		$normalized     = [];
		foreach ( $ranges as [ $from, $to, $cc ] ) {
			$cc = strtoupper( trim( (string) $cc ) );
			if ( '' === $cc ) {
				continue;
			}
			if ( ! isset( $index[ $cc ] ) ) {
				$index[ $cc ]    = count( $lookup->codes );
				$lookup->codes[] = $cc;
			}
			$normalized[] = [ (int) $from, (int) $to, $index[ $cc ] ];
		}
		usort( $normalized, static fn ( array $a, array $b ): int => $a[0] <=> $b[0] );
		$lookup->ranges = $normalized;
		return $lookup;
	}

	/** ISO country code for an IP, or '' when unknown/unavailable. */
	public function countryFor( string $ip ): string {
		$long = $this->ipv4Long( $ip );
		if ( null === $long ) {
			return '';
		}
		$this->ensureLoaded();
		if ( [] === $this->ranges ) {
			return '';
		}
		$lo = 0;
		$hi = count( $this->ranges ) - 1;
		while ( $lo <= $hi ) {
			$mid            = intdiv( $lo + $hi, 2 );
			[ $from, $to, $idx ] = $this->ranges[ $mid ];
			if ( $long < $from ) {
				$hi = $mid - 1;
			} elseif ( $long > $to ) {
				$lo = $mid + 1;
			} else {
				return $this->codes[ $idx ] ?? '';
			}
		}
		return '';
	}

	public function isLoaded(): bool {
		$this->ensureLoaded();
		return [] !== $this->ranges;
	}

	/** IPv4 -> unsigned long, or null for IPv6/invalid/private-reserved. */
	public function ipv4Long( string $ip ): ?int {
		$ip = trim( $ip );
		if ( str_contains( $ip, ':' ) ) {
			return null; // IPv6: v2.
		}
		$long = ip2long( $ip );
		if ( false === $long ) {
			return null;
		}
		$long &= 0xFFFFFFFF;
		if ( $this->isPrivateOrReserved( $long ) ) {
			return null;
		}
		return $long;
	}

	private function isPrivateOrReserved( int $ip ): bool {
		$a = ( $ip >> 24 ) & 0xFF;
		$b = ( $ip >> 16 ) & 0xFF;
		if ( 10 === $a || 127 === $a ) {
			return true;
		}
		if ( 172 === $a && $b >= 16 && $b <= 31 ) {
			return true;
		}
		if ( 192 === $a && 168 === $b ) {
			return true;
		}
		if ( 169 === $a && 254 === $b ) {
			return true;
		}
		if ( 100 === $a && $b >= 64 && $b <= 127 ) {
			return true;
		}
		if ( $a >= 224 ) {
			return true; // multicast/reserved.
		}
		return 0 === $a;
	}

	private function ensureLoaded(): void {
		if ( $this->loaded ) {
			return;
		}
		$this->loaded = true;
		$path         = '' !== $this->path ? $this->path : $this->defaultPath();
		if ( '' === $path || ! is_file( $path ) || ! is_readable( $path ) ) {
			return;
		}
		$raw = @file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local database file.
		if ( false === $raw || strlen( $raw ) < 8 || 'SPI1' !== substr( $raw, 0, 4 ) ) {
			return;
		}
		$off       = 4;
		$n         = unpack( 'v', substr( $raw, $off, 2 ) )[1];
		$off      += 2;
		$codes     = [ '' ];
		for ( $i = 0; $i < $n; $i++ ) {
			$codes[] = substr( $raw, $off, 2 );
			$off    += 2;
		}
		if ( strlen( $raw ) < $off + 4 ) {
			return;
		}
		$m      = unpack( 'V', substr( $raw, $off, 4 ) )[1];
		$off   += 4;
		$ranges = [];
		for ( $i = 0; $i < $m; $i++ ) {
			if ( strlen( $raw ) < $off + 10 ) {
				break;
			}
			$row      = unpack( 'Vfrom/Vto/vidx', substr( $raw, $off, 10 ) );
			$ranges[] = [ (int) $row['from'], (int) $row['to'], (int) $row['idx'] ];
			$off     += 10;
		}
		$this->codes  = $codes;
		$this->ranges = $ranges;
	}

	private function defaultPath(): string {
		$dir = defined( 'DFENCE_DIR' ) ? (string) DFENCE_DIR : dirname( __DIR__, 2 ) . '/';
		return rtrim( $dir, '/\\' ) . DIRECTORY_SEPARATOR . 'assets' . DIRECTORY_SEPARATOR . 'geoip' . DIRECTORY_SEPARATOR . 'country-lite.dat';
	}
}
