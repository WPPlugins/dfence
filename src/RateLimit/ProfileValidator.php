<?php
/**
 * Custom rate-limit profile validation (FREEMIUM §3.3: Free 3 /
 * Pro 25 custom profiles). Pure and deterministic so the admin form
 * and tests agree; the resolver also caps stored rows, so a bad
 * option written by another tool can never exceed the entitlement.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class ProfileValidator {

	public const MATCH_MODES = [ 'prefix', 'contains', 'exact' ];

	/**
	 * @param array<string, mixed>              $raw      Form input.
	 * @param array<int, array<string, mixed>>  $existing Current stored profiles.
	 * @param int                               $cap      Entitlement cap.
	 * @return array{ok: bool, errors: string[], profile: array<string, mixed>|null}
	 */
	/**
	 * Update an existing profile by stable name (edit form). The
	 * entitlement cap does not apply (count unchanged); renaming is
	 * allowed only to a name not already taken.
	 *
	 * @param array<string, mixed>             $raw
	 * @param array<int, array<string, mixed>> $existing
	 * @return array{ok: bool, errors: string[], profile: array<string, mixed>|null, profiles: array<int, array<string, mixed>>}
	 */
	public static function updateExisting( array $raw, array $existing, string $originalName ): array {
		$index = null;
		foreach ( $existing as $i => $profile ) {
			if ( is_array( $profile ) && ( $profile['name'] ?? '' ) === $originalName ) {
				$index = $i;
				break;
			}
		}
		if ( null === $index ) {
			return [ 'ok' => false, 'errors' => [ 'Profile not found.' ], 'profile' => null, 'profiles' => $existing ];
		}
		$others = $existing;
		array_splice( $others, $index, 1 );
		$result = self::normalize( $raw, $others, PHP_INT_MAX );
		if ( ! $result['ok'] || null === $result['profile'] ) {
			return [ 'ok' => false, 'errors' => $result['errors'], 'profile' => null, 'profiles' => $existing ];
		}
		$existing[ $index ] = $result['profile'];
		return [ 'ok' => true, 'errors' => [], 'profile' => $result['profile'], 'profiles' => array_values( $existing ) ];
	}

	public static function normalize( array $raw, array $existing, int $cap ): array {
		$errors = [];

		if ( count( $existing ) >= max( 0, $cap ) ) {
			return [
				'ok'      => false,
				'errors'  => [ sprintf( 'Profile limit reached (%d on this edition). Delete one or upgrade.', $cap ) ],
				'profile' => null,
			];
		}

		$name = isset( $raw['name'] ) && is_string( $raw['name'] ) ? strtolower( trim( $raw['name'] ) ) : '';
		$name = (string) preg_replace( '/[^a-z0-9_-]/', '', $name );
		$name = substr( $name, 0, 32 );
		if ( '' === $name ) {
			$errors[] = 'Name is required (letters, numbers, dashes).';
		}
		foreach ( $existing as $profile ) {
			if ( is_array( $profile ) && ( $profile['name'] ?? '' ) === $name ) {
				$errors[] = 'A profile with that name already exists.';
				break;
			}
		}

		$path = isset( $raw['path'] ) && is_string( $raw['path'] ) ? trim( $raw['path'] ) : '';
		if ( '' === $path || ! str_starts_with( $path, '/' ) || strlen( $path ) > 200 ) {
			$errors[] = 'Path must start with "/" and be at most 200 characters.';
		}

		$match = isset( $raw['match'] ) && is_string( $raw['match'] ) ? $raw['match'] : 'prefix';
		if ( ! in_array( $match, self::MATCH_MODES, true ) ) {
			$errors[] = 'Match mode must be prefix, contains, or exact.';
			$match    = 'prefix';
		}

		$capacity = isset( $raw['capacity'] ) ? (int) $raw['capacity'] : 0;
		if ( $capacity < 1 || $capacity > 10000 ) {
			$errors[] = 'Capacity must be between 1 and 10,000.';
			$capacity = 60;
		}

		$refill = isset( $raw['refill_per_second'] ) ? (float) $raw['refill_per_second'] : 0.0;
		if ( $refill < 0.01 || $refill > 1000 ) {
			$errors[] = 'Refill must be between 0.01 and 1,000 tokens/second.';
			$refill   = 1.0;
		}

		$ttl = isset( $raw['ttl_seconds'] ) ? (int) $raw['ttl_seconds'] : 300;
		$ttl = max( 60, min( 86400, $ttl ) );

		if ( [] !== $errors ) {
			return [ 'ok' => false, 'errors' => $errors, 'profile' => null ];
		}

		return [
			'ok'      => true,
			'errors'  => [],
			'profile' => [
				'name'              => $name,
				'path'              => $path,
				'match'             => $match,
				'capacity'          => $capacity,
				'refill_per_second' => $refill,
				'ttl_seconds'       => $ttl,
				'fail_open'         => ! empty( $raw['fail_open'] ),
			],
		];
	}
}
