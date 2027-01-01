<?php
/**
 * Redis adapter: atomic consume via a single Lua script
 * (RATE-LIMITING.md §4 tier 1). Requires ext-redis (or a compatible
 * client injected in tests) with a reachable server. Only selected
 * by StorageFactory when the probe passes; failures throw and the
 * RateLimiter fails open per profile policy.
 *
 * @package Dfence\RateLimit
 */

declare(strict_types=1);

namespace Dfence\RateLimit;

final class RedisStorage implements StorageInterface {

	private const LUA = <<<'LUA'
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local cur = redis.call('GET', key)
local tokens = capacity
local updated = now
if cur then
  local data = cjson.decode(cur)
  tokens = tonumber(data.tokens) or capacity
  updated = tonumber(data.updated_at) or now
end
local elapsed = math.max(0, now - updated)
tokens = math.min(capacity, tokens + elapsed * refill)
local allowed = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
end
redis.call('SET', key, cjson.encode({tokens = tokens, updated_at = now}), 'EX', ttl)
return {allowed, tokens}
LUA;

	/** @param object $client \Redis-compatible client (eval method). */
	public function __construct(
		private readonly object $client,
		private readonly string $prefix = 'sp_rl:',
	) {}

	public static function available(): bool {
		return class_exists( \Redis::class );
	}

	/**
	 * @param array{host?: string, port?: int, timeout?: float} $options
	 * @throws \RuntimeException When connection fails.
	 */
	public static function connect( array $options = [] ): self {
		if ( ! self::available() ) {
			throw new \RuntimeException( 'RedisStorage: ext-redis unavailable.' );
		}
		$client = new \Redis();
		$ok     = $client->connect(
			(string) ( $options['host'] ?? '127.0.0.1' ),
			(int) ( $options['port'] ?? 6379 ),
			(float) ( $options['timeout'] ?? 0.5 )
		);
		if ( ! $ok ) {
			throw new \RuntimeException( 'RedisStorage: connection failed.' );
		}
		return new self( $client );
	}

	public function consume( string $bucketKey, int $capacity, float $refillPerSecond, int $now, int $ttlSeconds ): BucketResult {
		$ttl    = max( 60, $ttlSeconds );
		$result = $this->client->eval(
			self::LUA,
			[ $this->prefix . $bucketKey, $capacity, $refillPerSecond, $now, $ttl ],
			1
		);
		if ( ! is_array( $result ) || ! isset( $result[0], $result[1] ) ) {
			throw new \RuntimeException( 'RedisStorage: malformed script result.' );
		}
		$allowed = 1 === (int) $result[0];
		return new BucketResult(
			$allowed,
			max( 0.0, (float) $result[1] ),
			$allowed ? 0 : ( $refillPerSecond > 0 ? (int) ceil( 1.0 / $refillPerSecond ) : 60 )
		);
	}

	public function name(): string {
		return 'redis';
	}

	public function guarantees(): array {
		return [ 'atomic' => true, 'persistent' => true ];
	}
}
