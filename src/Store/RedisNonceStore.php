<?php

declare(strict_types=1);

namespace Sealcomms\Store;

use InvalidArgumentException;
use Throwable;

/**
 * Shared nonce store on Redis (SET NX EX, atomic get-and-delete), through predis or phpredis.
 * Configure Redis with persistence and the "noeviction" policy (SPEC 13.4).
 *
 * Key prefixes: the $prefix argument is applied in code to every key, including the keys passed to EVAL.
 * A client-level prefix (predis "prefix", phpredis OPT_PREFIX) is applied by the client itself to commands and to
 * the declared EVAL keys alike, so commands and scripts always reach the same keys (verified against Redis 7 with
 * predis 2 and phpredis 6.3). A phpredis serializer or compression option is undone on values read by scripts.
 */
final class RedisNonceStore implements NonceStore
{
    private const TAKE_SCRIPT = "local v = redis.call('GET', KEYS[1]) if v then redis.call('DEL', KEYS[1]) end return v";
    private const INCREMENT_SCRIPT = "local v = redis.call('INCRBY', KEYS[1], ARGV[1]) if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end return v";

    private ?string $policy = null;
    private bool $policyRead = false;

    private readonly bool $predis;

    /**
     * @param object $client \Predis\ClientInterface or \Redis
     * @param string|null $identity connection identity for the dedication check; derived from the client when null
     */
    public function __construct(private readonly object $client, private readonly string $prefix = '', private readonly ?string $identity = null)
    {
        if (interface_exists(\Predis\ClientInterface::class) && $client instanceof \Predis\ClientInterface) {
            $this->predis = true;
        } elseif (class_exists(\Redis::class) && $client instanceof \Redis) {
            $this->predis = false;
        } else {
            throw new InvalidArgumentException('RedisNonceStore needs a Predis\ClientInterface or a Redis instance');
        }
    }

    public function add(string $key, int $ttlSeconds): bool
    {
        try {
            if ($this->predis) {
                $result = $this->client->set($this->prefix . $key, '1', 'EX', $ttlSeconds, 'NX');

                return $result !== null && (string) $result === 'OK';
            }
            $result = $this->client->set($this->prefix . $key, '1', ['nx', 'ex' => $ttlSeconds]);
        } catch (Throwable $e) {
            throw new NonceStoreException('nonce store unavailable', 0, $e);
        }
        if ($result === false && $this->lastError() !== null) {
            throw new NonceStoreException('nonce store unavailable');
        }

        return $result === true;
    }

    public function put(string $key, string $value, int $ttlSeconds): void
    {
        try {
            if ($this->predis) {
                $result = $this->client->set($this->prefix . $key, $value, 'EX', $ttlSeconds);
                $ok = $result !== null && (string) $result === 'OK';
            } else {
                $ok = $this->client->set($this->prefix . $key, $value, ['ex' => $ttlSeconds]) === true;
            }
        } catch (Throwable $e) {
            throw new NonceStoreException('nonce store unavailable', 0, $e);
        }
        if (!$ok) {
            throw new NonceStoreException('nonce store rejected the write');
        }
    }

    public function take(string $key): ?string
    {
        try {
            if ($this->predis) {
                $value = $this->client->eval(self::TAKE_SCRIPT, 1, $this->prefix . $key);
            } else {
                $value = $this->client->eval(self::TAKE_SCRIPT, [$this->evalKey($key)], 1);
                if ($value === false && $this->lastError() !== null) {
                    throw new NonceStoreException('nonce store unavailable');
                }
                if (is_string($value) && $this->packs()) {
                    // SET went through the client's serializer/compression; script results do not.
                    $value = method_exists($this->client, '_unpack') ? $this->client->_unpack($value) : $this->client->_unserialize($value);
                }
            }
        } catch (NonceStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new NonceStoreException('nonce store unavailable', 0, $e);
        }

        return is_string($value) ? $value : null;
    }

    public function increment(string $key, int $delta, int $ttlSeconds): int
    {
        try {
            $value = $this->predis
                ? $this->client->eval(self::INCREMENT_SCRIPT, 1, $this->prefix . $key, (string) $delta, (string) $ttlSeconds)
                : $this->client->eval(self::INCREMENT_SCRIPT, [$this->evalKey($key), (string) $delta, (string) $ttlSeconds], 1);
        } catch (Throwable $e) {
            throw new NonceStoreException('nonce store unavailable', 0, $e);
        }
        if (!is_int($value) && !(is_string($value) && preg_match('/^-?\d+$/', $value) === 1)) {
            throw new NonceStoreException('nonce store unavailable');
        }

        return (int) $value;
    }

    public function isShared(): bool
    {
        return true;
    }

    public function identity(): string
    {
        if ($this->identity !== null) {
            return $this->identity;
        }
        try {
            if ($this->predis) {
                $p = $this->client->getConnection()->getParameters();

                return sprintf('redis://%s@%s:%s/%s', $p->username ?? '', $p->host ?? $p->path ?? '', $p->port ?? '', $p->database ?? '0');
            }

            return sprintf('redis://%s:%s/%s', $this->client->getHost(), $this->client->getPort(), $this->client->getDbNum());
        } catch (Throwable) {
            return 'redis:unknown:' . spl_object_id($this->client);
        }
    }

    /**
     * Read once per instance with CONFIG GET maxmemory-policy; null when the command is refused.
     */
    public function evictionPolicy(): ?string
    {
        if ($this->policyRead) {
            return $this->policy;
        }
        try {
            $result = $this->predis ? $this->client->config('GET', 'maxmemory-policy') : $this->client->config('GET', 'maxmemory-policy');
        } catch (Throwable $e) {
            if (stripos($e->getMessage(), 'unknown command') !== false || stripos($e->getMessage(), 'noperm') !== false
                || stripos($e->getMessage(), 'no permissions') !== false || stripos($e->getMessage(), 'disabled') !== false) {
                $this->policyRead = true;

                return null;
            }
            throw new NonceStoreException('nonce store unavailable', 0, $e);
        }
        $this->policyRead = true;
        if (is_array($result)) {
            $this->policy = isset($result['maxmemory-policy']) ? (string) $result['maxmemory-policy'] : (isset($result[1]) ? (string) $result[1] : null);
        }

        return $this->policy;
    }

    /**
     * EVAL key: the store prefix only. Both clients apply their own prefix (predis "prefix", phpredis OPT_PREFIX)
     * to the declared script keys themselves, as the integration tests against a real server show.
     */
    private function evalKey(string $key): string
    {
        return $this->prefix . $key;
    }

    /**
     * Whether phpredis serializes or compresses values written by plain commands.
     */
    private function packs(): bool
    {
        $serializer = $this->client->getOption(\Redis::OPT_SERIALIZER);
        $compression = defined('Redis::OPT_COMPRESSION') ? $this->client->getOption(\Redis::OPT_COMPRESSION) : 0;

        return (int) $serializer !== 0 || (int) $compression !== 0;
    }

    private function lastError(): ?string
    {
        if ($this->predis) {
            return null;
        }
        $error = $this->client->getLastError();
        $this->client->clearLastError();

        return is_string($error) ? $error : null;
    }
}
