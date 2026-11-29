<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Store\RedisNonceStore;
use Sealcomms\Tests\Support\Keys;
use Sealcomms\Tests\Support\TestRedis;

/**
 * RedisNonceStore against a real Redis (SEALCOMMS_TEST_REDIS, database 15).
 */
final class RedisIntegrationTest extends TestCase
{
    /**
     * @return iterable<string, array{0: string}>
     */
    public static function clients(): iterable
    {
        yield 'phpredis, no prefix' => ['plain'];
        yield 'phpredis, OPT_PREFIX' => ['prefix'];
        yield 'phpredis, serializer off (Laravel default)' => ['serializer-none'];
        yield 'phpredis, PHP serializer' => ['serializer-php'];
        yield 'predis' => ['predis'];
        yield 'predis, prefix' => ['predis-prefix'];
    }

    private function store(string $mode): RedisNonceStore
    {
        if (str_starts_with($mode, 'predis')) {
            return new RedisNonceStore(TestRedis::predis($this, $mode === 'predis-prefix' ? ['prefix' => 'it-predis:'] : []), 'sealcomms-it:');
        }
        $redis = TestRedis::phpredis($this);
        if ($mode === 'prefix') {
            $redis->setOption(\Redis::OPT_PREFIX, 'it-phpredis:');
        }
        if ($mode === 'serializer-none') {
            $redis->setOption(\Redis::OPT_SERIALIZER, \Redis::SERIALIZER_NONE);
        }
        if ($mode === 'serializer-php') {
            $redis->setOption(\Redis::OPT_SERIALIZER, \Redis::SERIALIZER_PHP);
        }

        return new RedisNonceStore($redis, 'sealcomms-it:');
    }

    #[DataProvider('clients')]
    public function testOperations(string $mode): void
    {
        $store = $this->store($mode);
        $id = bin2hex(random_bytes(6));

        self::assertTrue($store->add("nonce:$id", 30));
        self::assertFalse($store->add("nonce:$id", 30), 'set-if-absent');

        $secret = base64_encode(random_bytes(72));
        $store->put("hs:$id", $secret, 30);
        self::assertSame($secret, $store->take("hs:$id"), 'value written by SET comes back unchanged through the script');
        self::assertNull($store->take("hs:$id"), 'take deletes');
        self::assertNull($store->take("missing:$id"));

        self::assertSame(1, $store->increment("c:$id", 1, 30));
        self::assertSame(3, $store->increment("c:$id", 2, 30));
        self::assertSame(2, $store->increment("c:$id", -1, 30));
        self::assertSame(2, $store->increment("c:$id", 0, 30));

        self::assertTrue($store->isShared());
        self::assertSame('noeviction', $store->evictionPolicy());
        [$host, $port] = TestRedis::address();
        self::assertStringContainsString($host . ':' . $port . '/' . TestRedis::DATABASE, $store->identity());
    }

    public function testTtlsAreSet(): void
    {
        $redis = TestRedis::phpredis($this);
        $store = new RedisNonceStore($redis, 'sealcomms-it:');
        $id = bin2hex(random_bytes(6));
        $store->add("nonce:$id", 240);
        $store->put("hs:$id", 'x', 120);
        $store->increment("c:$id", 1, 300);
        $store->increment("c:$id", 1, 999);
        self::assertGreaterThan(230, $redis->ttl("sealcomms-it:nonce:$id"));
        self::assertGreaterThan(110, $redis->ttl("sealcomms-it:hs:$id"));
        $ttl = $redis->ttl("sealcomms-it:c:$id");
        self::assertGreaterThan(290, $ttl);
        self::assertLessThanOrEqual(300, $ttl, 'a counter keeps the TTL of its creation');
        $redis->del(["sealcomms-it:nonce:$id", "sealcomms-it:hs:$id", "sealcomms-it:c:$id"]);
    }

    public function testAtomicityAcrossProcesses(): void
    {
        TestRedis::phpredis($this);
        $redis = TestRedis::phpredis($this);
        $store = new RedisNonceStore($redis, 'sealcomms-it:');
        $id = bin2hex(random_bytes(6));
        $store->put("hs:$id", 'only-once', 60);

        [$host, $port] = TestRedis::address();
        $script = sprintf(
            '<?php require %s; $r = new Redis(); $r->connect(%s, %d); $r->select(%d); $s = new Sealcomms\Store\RedisNonceStore($r, "sealcomms-it:");'
            . ' usleep(200000 - (int) (microtime(true) * 1e6) %% 200000);'
            . ' echo json_encode(["take" => $s->take("hs:%s"), "add" => $s->add("nonce:%s", 60), "inc" => $s->increment("c:%s", 1, 60)]);',
            var_export(dirname(__DIR__, 2) . '/vendor/autoload.php', true),
            var_export($host, true),
            $port,
            TestRedis::DATABASE,
            $id,
            $id,
            $id,
        );
        $file = tempnam(sys_get_temp_dir(), 'sealcomms-race');
        file_put_contents($file, $script);
        $processes = [];
        for ($i = 0; $i < 8; $i++) {
            $processes[] = proc_open([PHP_BINARY, $file], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            $outputs[$i] = $pipes;
        }
        $results = [];
        foreach ($processes as $i => $process) {
            $results[] = json_decode((string) stream_get_contents($outputs[$i][1]), true);
            proc_close($process);
        }
        unlink($file);

        self::assertCount(8, array_filter($results, 'is_array'));
        self::assertSame(1, count(array_filter($results, static fn (array $r) => $r['take'] === 'only-once')), 'exactly one process takes the handshake');
        self::assertSame(1, count(array_filter($results, static fn (array $r) => $r['add'] === true)), 'exactly one process registers the nonce');
        $counts = array_map(static fn (array $r) => $r['inc'], $results);
        sort($counts);
        self::assertSame(range(1, 8), $counts, 'every increment is counted once');
        $redis->del(["sealcomms-it:nonce:$id", "sealcomms-it:c:$id"]);
    }

    public function testProductionConfiguredCheckWithRealStore(): void
    {
        $redis = TestRedis::phpredis($this);
        $store = new RedisNonceStore($redis);
        $base = ['transport_key' => Keys::transport(), 'signing_key' => Keys::signingCurrent(), 'environment' => 'production'];
        self::assertSame(TransportState::Secure, Config::fromArray($base)->state($store));
        self::assertSame(TransportState::Misconfigured, Config::fromArray($base + ['host_store_identities' => [$store->identity()]])->state($store), 'not dedicated');
    }
}
