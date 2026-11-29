<?php

declare(strict_types=1);

namespace Sealcomms\Store;

use InvalidArgumentException;
use Throwable;

/**
 * Shared nonce store on Redis (SET NX EX, atomic get-and-delete), through predis or phpredis.
 * Configure Redis with persistence and the "noeviction" policy (SPEC 13.4).
 */
final class RedisNonceStore implements NonceStore
{
    private const TAKE_SCRIPT = "local v = redis.call('GET', KEYS[1]) if v then redis.call('DEL', KEYS[1]) end return v";

    private readonly bool $predis;

    /**
     * @param object $client \Predis\ClientInterface or \Redis
     */
    public function __construct(private readonly object $client, private readonly string $prefix = '')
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
                $value = $this->client->eval(self::TAKE_SCRIPT, [$this->prefix . $key], 1);
                if ($value === false && $this->lastError() !== null) {
                    throw new NonceStoreException('nonce store unavailable');
                }
            }
        } catch (NonceStoreException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new NonceStoreException('nonce store unavailable', 0, $e);
        }

        return is_string($value) ? $value : null;
    }

    public function isShared(): bool
    {
        return true;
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
