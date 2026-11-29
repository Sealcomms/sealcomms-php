<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Predis\Client;
use Sealcomms\Server\HandshakeService;
use Sealcomms\Store\RedisNonceStore;
use Sealcomms\Tests\Support\RecordingPredisConnection;
use Sealcomms\Tests\Support\TestRedis;

/**
 * Commands and EVAL scripts must reach the same keys when the client has a key prefix (review finding N3).
 */
final class RedisPrefixTest extends TestCase
{
    public function testPredisPrefixAppliesToCommandsAndScripts(): void
    {
        $connection = new RecordingPredisConnection();
        $store = new RedisNonceStore(new Client($connection, ['prefix' => 'app:']), 'sealcomms:');

        self::assertTrue($store->add('nonce:1', 240));
        self::assertFalse($store->add('nonce:1', 240));
        $store->put('handshake:1', 'secret', 120);
        self::assertSame('secret', $store->take('handshake:1'));
        self::assertNull($store->take('handshake:1'));
        self::assertSame(1, $store->increment('bucket:v4/24:203.0.113.0', 1, 240));
        self::assertSame(2, $store->increment('bucket:v4/24:203.0.113.0', 1, 240));
        self::assertSame(1, $store->increment('bucket:v4/24:203.0.113.0', -1, 240));

        foreach ($connection->touched as $key) {
            self::assertStringStartsWith('app:sealcomms:', $key);
        }
        self::assertSame(['app:sealcomms:nonce:1', 'app:sealcomms:bucket:v4/24:203.0.113.0'], array_keys($connection->data));
        self::assertSame('noeviction', $store->evictionPolicy());
        self::assertSame('redis://@recording:6379/3', $store->identity());
    }

    public function testPhpredisPrefixAppliesToScripts(): void
    {
        $redis = TestRedis::phpredis($this);
        $redis->setOption(\Redis::OPT_PREFIX, 'phpredis-test:');
        $store = new RedisNonceStore($redis, 'sealcomms:');
        $key = 'n:' . bin2hex(random_bytes(4));
        $store->put($key, 'v', 30);
        self::assertSame('v', $store->take($key), 'EVAL sees the OPT_PREFIX key written by SET');
        self::assertSame(1, $store->increment($key . ':c', 1, 30));
        self::assertTrue($store->add($key . ':c2', 30));
        $raw = TestRedis::phpredis($this);
        self::assertSame(1, $raw->exists('phpredis-test:sealcomms:' . $key . ':c'), 'script counter lives under OPT_PREFIX');
        self::assertSame(1, $raw->exists('phpredis-test:sealcomms:' . $key . ':c2'), 'SET NX key lives under OPT_PREFIX');
        $raw->del(['phpredis-test:sealcomms:' . $key . ':c', 'phpredis-test:sealcomms:' . $key . ':c2']);
    }

    public function testPredisPrefixAgainstARealServer(): void
    {
        $client = TestRedis::predis($this, ['prefix' => 'predis-test:']);
        $store = new RedisNonceStore($client, 'sealcomms:');
        $key = 'n:' . bin2hex(random_bytes(4));
        $store->put($key, 'v', 30);
        self::assertSame('v', $store->take($key));
        self::assertSame(2, $store->increment($key . ':c', 2, 30));
        $raw = TestRedis::predis($this);
        self::assertSame(1, $raw->exists('predis-test:sealcomms:' . $key . ':c'));
        $raw->del(['predis-test:sealcomms:' . $key . ':c']);
    }
}
