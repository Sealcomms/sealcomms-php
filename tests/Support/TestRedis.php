<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use PHPUnit\Framework\TestCase;

/**
 * Real Redis for integration tests: SEALCOMMS_TEST_REDIS=host:port (default 127.0.0.1:6379), database 15.
 * Tests are skipped when the server is unreachable.
 */
final class TestRedis
{
    public const DATABASE = 15;

    /**
     * @return array{0: string, 1: int}
     */
    public static function address(): array
    {
        $value = getenv('SEALCOMMS_TEST_REDIS') ?: '127.0.0.1:6379';
        $parts = explode(':', $value, 2);

        return [$parts[0], (int) ($parts[1] ?? 6379)];
    }

    public static function reachable(): bool
    {
        [$host, $port] = self::address();
        $socket = @fsockopen($host, $port, $errno, $error, 0.5);
        if ($socket === false) {
            return false;
        }
        fclose($socket);

        return true;
    }

    public static function requireServer(TestCase $test): void
    {
        if (!self::reachable()) {
            [$host, $port] = self::address();
            $test->markTestSkipped('no Redis server at ' . $host . ':' . $port . ' (set SEALCOMMS_TEST_REDIS)');
        }
    }

    public static function phpredis(TestCase $test): \Redis
    {
        if (!class_exists(\Redis::class)) {
            $test->markTestSkipped('ext-redis not installed');
        }
        self::requireServer($test);
        [$host, $port] = self::address();
        $redis = new \Redis();
        $redis->connect($host, $port, 1.0);
        $redis->select(self::DATABASE);

        return $redis;
    }

    public static function predis(TestCase $test, array $options = []): \Predis\Client
    {
        self::requireServer($test);
        [$host, $port] = self::address();

        return new \Predis\Client(['host' => $host, 'port' => $port, 'database' => self::DATABASE], $options);
    }
}
