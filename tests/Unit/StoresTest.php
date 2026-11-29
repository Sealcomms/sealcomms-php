<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Sealcomms\RateLimit\InMemoryRateLimiter;
use Sealcomms\RateLimit\NonceStoreRateLimiter;
use Sealcomms\Server\HandshakeStore;
use Sealcomms\Store\InMemoryNonceStore;
use Sealcomms\Store\NonceStoreException;
use Sealcomms\Store\RedisNonceStore;
use Sealcomms\Keys\TransportKey;
use Sealcomms\Tests\Support\FakePredis;
use Sealcomms\Tests\Support\Keys;
use Sealcomms\Time\FrozenClock;

final class StoresTest extends TestCase
{
    public function testInMemoryStore(): void
    {
        $clock = new FrozenClock(1000);
        $store = new InMemoryNonceStore($clock);
        self::assertTrue($store->add('a', 10));
        self::assertFalse($store->add('a', 10));
        $clock->advance(10);
        self::assertTrue($store->add('a', 10), 'expired keys are free again');
        $store->put('b', 'value', 5);
        self::assertSame('value', $store->take('b'));
        self::assertNull($store->take('b'), 'take is get-and-delete');
        self::assertFalse($store->isShared());
        $store->setFailing(true);
        $this->expectException(NonceStoreException::class);
        $store->add('c', 1);
    }

    public function testRedisStoreWithPredis(): void
    {
        $redis = new FakePredis();
        $store = new RedisNonceStore($redis, 'app:');
        self::assertTrue($store->isShared());
        self::assertTrue($store->add('n', 180));
        self::assertSame(180, $redis->ttl['app:n']);
        self::assertFalse($store->add('n', 180));
        $store->put('h', 'secret', 120);
        self::assertSame('secret', $store->take('h'));
        self::assertNull($store->take('h'));
        $redis->down = true;
        foreach ([fn () => $store->add('x', 1), fn () => $store->put('x', 'v', 1), fn () => $store->take('x')] as $op) {
            try {
                $op();
                self::fail('expected a store exception');
            } catch (NonceStoreException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testRedisStoreRejectsOtherClients(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new RedisNonceStore(new \stdClass());
    }

    public function testRateLimiters(): void
    {
        $clock = new FrozenClock(1200);
        foreach ([new InMemoryRateLimiter($clock), new NonceStoreRateLimiter(new InMemoryNonceStore($clock), $clock)] as $limiter) {
            self::assertTrue($limiter->attempt('ip', 2, 60));
            self::assertTrue($limiter->attempt('ip', 2, 60));
            self::assertFalse($limiter->attempt('ip', 2, 60));
            self::assertTrue($limiter->attempt('other', 2, 60));
            $clock->advance(60);
            self::assertTrue($limiter->attempt('ip', 2, 60));
            $clock->set(1200);
        }
    }

    public function testHandshakeSecretIsEncryptedAtRest(): void
    {
        $transport = TransportKey::fromBase64(Keys::transport());
        $secret = random_bytes(32);
        $stored = HandshakeStore::encrypt($transport, $secret);
        self::assertStringNotContainsString(base64_encode($secret), $stored);
        self::assertSame(72, strlen(base64_decode($stored)));
        self::assertSame($secret, HandshakeStore::decrypt($transport, $stored));
        self::assertNull(HandshakeStore::decrypt(TransportKey::fromSecret(random_bytes(32)), $stored), 'another transport key cannot decrypt');
        self::assertNull(HandshakeStore::decrypt($transport, 'garbage'));
        self::assertSame('h:' . substr(hash('sha256', 'abc'), 0, 32), HandshakeStore::scope('abc'));
    }
}
