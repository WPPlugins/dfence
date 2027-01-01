<?php
/**
 * IP/client restrictions and allow entries (DATABASE.md §2, v5).
 * Subjects are stored keyed-hashed (never raw IPs by default, §7).
 * CIDR entries additionally store their network/bits so ranges can
 * actually be enforced (an exact hash cannot represent a range).
 * All active rows load in one cached query per request.
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

use Dfence\Firewall\TrustedProxyResolver;

class RestrictionRepository {

	/** subject_type values; 'allow' entries skip nuisance controls only. */
	public const TYPES = [ 'ip', 'cidr', 'client', 'allow' ];

	private const CACHE_KEY = 'dfence_restrictions_v1';
	private const CACHE_TTL = 300;

	/** @var array<int, array<string, mixed>>|null Shared network rows (M12), null = disabled. */
	private ?array $sharedRows = null;

	public function __construct(
		private readonly string $hashKey = '',
	) {}

	/**
	 * Merge shared network restriction rows into enforcement reads
	 * (M12). Rows use the table row shape but their subject_hash was
	 * computed with the writing blog's key, so enforcement matches
	 * CIDR ranges and re-hashes raw subjects instead: shared rows
	 * carry `subject` (raw IP/CIDR, site-option scope) when present.
	 *
	 * @param array<int, array<string, mixed>> $rows
	 */
	public function setSharedRestrictionRows( array $rows ): void {
		$this->sharedRows = $rows;
	}

	public function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'dfence_restrictions';
	}

	private function available(): bool {
		global $wpdb;
		return isset( $wpdb ) && $wpdb instanceof \wpdb;
	}

	public static function hashSubject( string $subject, string $key = '' ): string {
		$subject = trim( $subject );
		return '' !== $key ? hash_hmac( 'sha256', $subject, $key ) : hash( 'sha256', $subject );
	}

	private function hash( string $subject ): string {
		return self::hashSubject( $subject, $this->hashKey );
	}

	/** Active + permanent restrictions (rows still within their window). */
	/** @return array<int, array<string, mixed>> */
	public function active( int $now ): array {
		$nowStr = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
		$out    = [];
		foreach ( $this->rows() as $row ) {
			$expires = $row['expires_at'] ?? null;
			if ( null === $expires || (string) $expires > $nowStr ) {
				$out[] = $row;
			}
		}
		return $out;
	}

	/**
	 * Paged active listing for the admin UI (real DB query — the
	 * enforcement loader `rows()` is capped at 500 cached rows and
	 * must not silently hide entries from admins).
	 *
	 * @return array{rows: array<int, array<string, mixed>>, total: int, page: int, pages: int, per_page: int}
	 */
	public function paged( int $now, ?string $type = null, int $page = 1, int $perPage = 25 ): array {
		$perPage = max( 1, min( 200, $perPage ) );
		$total   = $this->countActive( $now, $type );
		$pages   = max( 1, (int) ceil( $total / $perPage ) );
		$page    = max( 1, min( $pages, $page ) );
		$offset  = ( $page - 1 ) * $perPage;

		global $wpdb;
		$rows = [];
		if ( $this->available() ) {
			$nowStr = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
			if ( null !== $type && in_array( $type, self::TYPES, true ) ) {
				$found = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
					$wpdb->prepare(
						'SELECT id, subject_hash, subject_type, cidr_network, cidr_bits, reason_code, starts_at, expires_at, created_by, created_at FROM %i WHERE (expires_at IS NULL OR expires_at > %s) AND subject_type = %s ORDER BY id DESC LIMIT %d OFFSET %d',
						$this->table(),
						$nowStr,
						$type,
						$perPage,
						$offset
					),
					ARRAY_A
				);
			} else {
				$found = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
					$wpdb->prepare(
						'SELECT id, subject_hash, subject_type, cidr_network, cidr_bits, reason_code, starts_at, expires_at, created_by, created_at FROM %i WHERE expires_at IS NULL OR expires_at > %s ORDER BY id DESC LIMIT %d OFFSET %d',
						$this->table(),
						$nowStr,
						$perPage,
						$offset
					),
					ARRAY_A
				);
			}
			$rows = is_array( $found ) ? $found : [];
		}

		return [
			'rows'     => $rows,
			'total'    => $total,
			'page'     => $page,
			'pages'    => $pages,
			'per_page' => $perPage,
		];
	}

	public function countActive( int $now, ?string $type = null ): int {
		global $wpdb;
		if ( ! $this->available() ) {
			return 0;
		}
		$nowStr = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
		if ( null !== $type && in_array( $type, self::TYPES, true ) ) {
			$n = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i WHERE (expires_at IS NULL OR expires_at > %s) AND subject_type = %s',
					$this->table(),
					$nowStr,
					$type
				)
			);
		} else {
			$n = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared inline above (custom tables; values bound).
				$wpdb->prepare(
					'SELECT COUNT(*) FROM %i WHERE expires_at IS NULL OR expires_at > %s',
					$this->table(),
					$nowStr
				)
			);
		}
		return is_numeric( $n ) ? (int) $n : 0;
	}

	/** Extend (or shorten) a restriction's expiry. Null = permanent. */
	public function extend( int $id, ?int $newExpiry): bool {
		global $wpdb;
		if ( ! $this->available() || $id < 1 ) {
			return false;
		}
		$ok = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'UPDATE %i SET expires_at = %s WHERE id = %d',
				$this->table(),
				null !== $newExpiry ? gmdate( 'Y-m-d H:i:s', $newExpiry ) : null, // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC storage.
				$id
			)
		);
		$this->flush();
		return false !== $ok;
	}

	public function add( string $subject, string $type, string $reason, ?int $expiresAt, int $createdBy, int $now ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$subject = trim( $subject );
		$type    = in_array( $type, self::TYPES, true ) ? $type : 'ip';
		$network = null;
		$bits    = null;
		if ( 'cidr' === $type || str_contains( $subject, '/' ) ) {
			$parsed = self::normalizeCidr( $subject );
			if ( null === $parsed ) {
				return false;
			}
			$type    = 'allow' === $type ? 'allow' : 'cidr';
			$network = $parsed['network'];
			$bits    = $parsed['bits'];
		}
		$ok = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'INSERT INTO %i (subject_hash, subject_type, reason_code, cidr_network, cidr_bits, starts_at, expires_at, created_by, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%d,%s)',
				$this->table(),
				$this->hash( $subject ),
				$type,
				substr( $reason, 0, 64 ),
				$network,
				$bits,
				gmdate( 'Y-m-d H:i:s', $now ), // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC storage.
				null !== $expiresAt ? gmdate( 'Y-m-d H:i:s', $expiresAt ) : null, // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- as above.
				$createdBy,
				gmdate( 'Y-m-d H:i:s', $now ) // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- as above.
			)
		);
		$this->flush();
		return false !== $ok;
	}

	public function delete( int $id ): bool {
		global $wpdb;
		if ( ! $this->available() ) {
			return false;
		}
		$ok = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare( 'DELETE FROM %i WHERE id = %d', $this->table(), $id )
		);
		$this->flush();
		return false !== $ok;
	}

	/** True when $subject (raw IP) is explicitly restricted (active window). */
	public function isRestricted( string $subject, int $now ): bool {
		if ( '' === $subject ) {
			return false;
		}
		$hash  = $this->hash( $subject );
		$nowStr = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
		foreach ( $this->rows() as $row ) {
			if ( 'allow' === ( $row['subject_type'] ?? '' ) ) {
				continue;
			}
			if ( ! self::inWindow( $row, $nowStr ) ) {
				continue;
			}
			if ( hash_equals( (string) ( $row['subject_hash'] ?? '' ), $hash ) ) {
				return true;
			}
			if ( self::rowCovers( $row, $subject ) ) {
				return true;
			}
		}
		return $this->sharedMatches( $subject, $now, false );
	}

	/** True when $subject (raw IP) has an active allow entry. */
	public function isAllowed( string $subject, int $now ): bool {
		if ( '' === $subject ) {
			return false;
		}
		$hash   = $this->hash( $subject );
		$nowStr = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
		foreach ( $this->rows() as $row ) {
			if ( 'allow' !== ( $row['subject_type'] ?? '' ) || ! self::inWindow( $row, $nowStr ) ) {
				continue;
			}
			if ( hash_equals( (string) ( $row['subject_hash'] ?? '' ), $hash ) || self::rowCovers( $row, $subject ) ) {
				return true;
			}
		}
		return $this->sharedMatches( $subject, $now, true );
	}

	/**
	 * Shared network rows (M12): match by re-hashing the raw subject
	 * with THIS blog's key (hashes in shared rows were made with
	 * another blog's key and cannot be compared), plus CIDR cover.
	 * Fail-open on any malformed row.
	 */
	private function sharedMatches( string $subject, int $now, bool $wantAllow ): bool {
		if ( null === $this->sharedRows || '' === $subject ) {
			return false;
		}
		$nowStr = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
		$hash   = $this->hash( $subject );
		foreach ( $this->sharedRows as $row ) {
			if ( ! is_array( $row ) || ! self::inWindow( $row, $nowStr ) ) {
				continue;
			}
			$isAllow = 'allow' === ( $row['subject_type'] ?? '' );
			if ( $wantAllow !== $isAllow ) {
				continue;
			}
			$raw = isset( $row['subject'] ) && is_string( $row['subject'] ) ? trim( $row['subject'] ) : '';
			if ( '' !== $raw && hash_equals( $this->hash( $raw ), $hash ) ) {
				return true;
			}
			if ( self::rowCovers( $row, $subject ) ) {
				return true;
			}
		}
		return false;
	}

	/** Batched purge of expired restrictions (retention cron companion). */
	public function purgeExpired( int $now, int $batchSize = 500 ): int {
		global $wpdb;
		if ( ! $this->available() ) {
			return 0;
		}
		$batchSize = max( 1, min( 5000, $batchSize ) );
		$nowStr    = gmdate( 'Y-m-d H:i:s', $now ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC from caller clock.
		$deleted   = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'DELETE FROM %i WHERE expires_at IS NOT NULL AND expires_at <= %s LIMIT %d',
				$this->table(),
				$nowStr,
				$batchSize
			)
		);
		$this->flush();
		return is_int( $deleted ) ? $deleted : 0;
	}

	/**
	 * Normalize "10.0.0.0/8" or "203.0.113.5" to network + bits.
	 * Masks host bits so containment checks compare canonical ranges.
	 *
	 * @return array{network: string, bits: int}|null
	 */
	public static function normalizeCidr( string $cidr ): ?array {
		$cidr = trim( $cidr );
		if ( ! str_contains( $cidr, '/' ) ) {
			return false !== filter_var( $cidr, FILTER_VALIDATE_IP )
				? [ 'network' => $cidr, 'bits' => self::maxBits( $cidr ) ]
				: null;
		}
		[ $ip, $bits ] = explode( '/', $cidr, 2 );
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) || ! ctype_digit( $bits ) ) {
			return null;
		}
		$bitsInt = (int) $bits;
		$max     = self::maxBits( $ip );
		if ( $bitsInt < 0 || $bitsInt > $max ) {
			return null;
		}
		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return null;
		}
		$bytes = strlen( $packed );
		$out   = '';
		$full  = intdiv( $bitsInt, 8 );
		$rem   = $bitsInt % 8;
		for ( $i = 0; $i < $bytes; $i++ ) {
			if ( $i < $full ) {
				$out .= $packed[ $i ];
			} elseif ( $i === $full && $rem > 0 ) {
				$mask = 0xFF << ( 8 - $rem ) & 0xFF;
				$out .= chr( ord( $packed[ $i ] ) & $mask );
			} else {
				$out .= "\x00";
			}
		}
		$network = inet_ntop( $out );
		return false === $network ? null : [ 'network' => $network, 'bits' => $bitsInt ];
	}

	/** @param array<string, mixed> $row */
	private static function inWindow( array $row, string $nowStr ): bool {
		$expires = $row['expires_at'] ?? null;
		return null === $expires || (string) $expires > $nowStr;
	}

	/** @param array<string, mixed> $row */
	private static function rowCovers( array $row, string $ip ): bool {
		$network = $row['cidr_network'] ?? null;
		$bits    = $row['cidr_bits'] ?? null;
		if ( ! is_string( $network ) || '' === $network || null === $bits ) {
			return false;
		}
		return TrustedProxyResolver::ipInRange( $ip, $network . '/' . (int) $bits );
	}

	private static function maxBits( string $ip ): int {
		return str_contains( $ip, ':' ) ? 128 : 32;
	}

	/** @return array<int, array<string, mixed>> */
	private function rows(): array {
		global $wpdb;
		if ( ! $this->available() ) {
			return [];
		}
		if ( function_exists( 'wp_cache_get' ) ) {
			$cached = wp_cache_get( self::CACHE_KEY, 'dfence' );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Prepared above.
			$wpdb->prepare(
				'SELECT id, subject_hash, subject_type, cidr_network, cidr_bits, reason_code, starts_at, expires_at, created_by, created_at FROM %i ORDER BY id DESC LIMIT 500',
				$this->table()
			),
			ARRAY_A
		);
		$rows = is_array( $rows ) ? $rows : [];
		if ( function_exists( 'wp_cache_set' ) ) {
			wp_cache_set( self::CACHE_KEY, $rows, 'dfence', self::CACHE_TTL );
		}
		return $rows;
	}

	private function flush(): void {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( self::CACHE_KEY, 'dfence' );
		}
	}
}
