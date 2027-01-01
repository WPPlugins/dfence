<?php
/**
 * Immutable request snapshot for inspection.
 * Original request data is never mutated (AGENTS.md hard rule).
 *
 * @package Dfence\Http
 */

declare(strict_types=1);

namespace Dfence\Http;

final class RequestContext {

	/**
	 * @param array<string, string[]> $queryParams Duplicate-preserving query map.
	 * @param array<string, string>   $headers   Lower-cased header names.
	 */
	public function __construct(
		public readonly string $requestId,
		public readonly string $method,
		public readonly string $path,
		public readonly array $queryParams,
		public readonly array $headers,
		public readonly string $clientIp,
		public readonly string $sourceClass,
		public readonly string $userAgentClass,
		public readonly string $requestType,
		/** Raw sp_verified cookie value (unverified here; HMAC-checked by ChallengeManager). */
		public readonly ?string $verifiedCookie = null,
		/**
		 * Bounded body inspection snippets (values only, never logged).
		 * Populated by RequestFactory for urlencoded/JSON bodies only,
		 * each capped; empty for multipart/unknown content types.
		 *
		 * @var string[]
		 */
		public readonly array $bodySnippets = [],
		/** ISO country code resolved locally from the bundled GeoIP table ('' = unknown/private/IPv6). Never logged raw; used only by the country rule field and global country lists. */
		public readonly string $countryCode = '',
	) {}
}
