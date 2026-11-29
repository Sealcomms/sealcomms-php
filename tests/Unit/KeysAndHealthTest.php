<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Sealcomms\Config\Config;
use Sealcomms\Encoding\Base64;
use Sealcomms\Encoding\Json;
use Sealcomms\Health\HealthCheck;
use Sealcomms\Health\HealthItem;
use Sealcomms\Keys\KeyGenerator;
use Sealcomms\Keys\SigningKey;
use Sealcomms\Keys\TransportKey;
use Sealcomms\Route\RoutePatterns;
use Sealcomms\Server\DefaultInputNormalizer;
use Sealcomms\Server\UploadDecryptor;
use Sealcomms\Store\InMemoryNonceStore;
use Sealcomms\Store\RedisNonceStore;
use Sealcomms\Tests\Support\FakePredis;
use Sealcomms\Tests\Support\Keys;

final class KeysAndHealthTest extends TestCase
{
    public function testKeyGenerator(): void
    {
        $transport = KeyGenerator::transportKey();
        self::assertSame($transport['public_key'], TransportKey::fromBase64($transport['secret'])->publicKeyBase64());
        self::assertSame($transport['key_id'], TransportKey::fromBase64($transport['secret'])->keyId);
        $signing = KeyGenerator::signingKey();
        self::assertSame($signing['public_key'], SigningKey::fromBase64($signing['secret'])->public->base64());
        self::assertSame(64, strlen(base64_decode($signing['secret'])));
        $bff = KeyGenerator::bffSecret();
        self::assertSame(43, strlen($bff));
        self::assertNotSame($bff, KeyGenerator::bffSecret());
        self::assertSame('SEALCOMMS_BFF_SECRET_ADMIN_PANEL', KeyGenerator::bffSecretVariable('admin-panel'));
    }

    public function testHealthCheckReportsEveryItem(): void
    {
        $config = Config::fromArray([
            'transport_key' => Keys::transport(),
            'signing_key' => Keys::signingCurrent(),
            'signing_next_key' => Keys::signingNext(),
            'bff_clients' => ['web' => str_repeat('w', 32)],
            'bff_routes' => ['web' => [['browser' => 'GET /bff/**', 'api' => 'GET /api/v1/**']]],
        ], true);
        $report = (new HealthCheck($config, new RedisNonceStore(new FakePredis())))->run();
        self::assertTrue($report->ok(), $report->render());
        self::assertSame(0, $report->exitCode());
        $text = $report->render();
        foreach (['state: secure', '7701d26e3d766896', '318550cabb36a258', '4c67a033b42414eb', 'web', 'reachable', 'TRUSTED_PROXIES is empty'] as $needle) {
            self::assertStringContainsString($needle, $text);
        }
        self::assertStringNotContainsString(Keys::signingCurrent(), $text);
        self::assertStringNotContainsString(str_repeat('w', 32), $text);
    }

    public function testHealthCheckFails(): void
    {
        $config = Config::fromArray(['transport_key' => Keys::transport(), 'handshake_ttl' => 5], true);
        $store = new InMemoryNonceStore();
        $report = (new HealthCheck($config, $store))->run();
        self::assertFalse($report->ok());
        self::assertSame(1, $report->exitCode());
        $failures = array_map(static fn (HealthItem $i) => $i->message, $report->withStatus(HealthItem::FAIL));
        self::assertContains('misconfigured', $failures);
        self::assertContains('SEALCOMMS_SIGNING_KEY is required in production', $failures);
        self::assertContains('SEALCOMMS_HANDSHAKE_TTL must be in 30..300, got 5', $failures);

        $store->setFailing(true);
        $unreachable = (new HealthCheck(Config::fromArray(['transport_key' => Keys::transport(), 'require_shared_store' => 'false'], false), $store))->run();
        self::assertFalse($unreachable->ok());
    }

    public function testStrictBase64(): void
    {
        self::assertSame('', Base64::decode(''));
        self::assertNull(Base64::decode('YQ'));
        self::assertNull(Base64::decode('YR=='), 'non-canonical trailing bits');
        self::assertNull(Base64::decode('Y Q=='));
        self::assertNull(Base64::decode('YQ==='));
        self::assertNull(Base64::decode('-_8='));
        self::assertSame('a', Base64::decode('YQ=='));
        self::assertSame('BLzufwGks-XpKF0XGTMrUJrxPm_SwO1jEgFLI_RlN9E', Base64::urlEncode(Base64::decode('BLzufwGks+XpKF0XGTMrUJrxPm/SwO1jEgFLI/RlN9E=')));
    }

    public function testJsonMinifyKeepsValues(): void
    {
        self::assertSame('{"a":1.0,"b":{},"c":"x y\"\\\\ z","d":[1,2]}', Json::minify("{ \"a\": 1.0,\n \"b\": {}, \"c\": \"x y\\\"\\\\ z\", \"d\": [1, 2] }"));
        self::assertSame('"Café – ' . "\u{2028}" . ' a/b"', Json::encode("Café – \u{2028} a/b"), 'no escaping of /, non-ASCII or U+2028');
    }

    public function testNormalizerIsIdempotent(): void
    {
        $n = new DefaultInputNormalizer();
        $input = ['a' => ' x ', 'b' => '', 'password' => ' p ', 'list' => [' 1 ', ['current_password' => ' c ']], 'n' => 5];
        $once = $n->normalize($input, Config::DEFAULT_PASSWORD_FIELDS);
        self::assertSame(['a' => 'x', 'b' => null, 'password' => ' p ', 'list' => ['1', ['current_password' => ' c ']], 'n' => 5], $once);
        self::assertSame($once, $n->normalize($once, Config::DEFAULT_PASSWORD_FIELDS));
    }

    public function testFieldPaths(): void
    {
        self::assertSame(['attachments', ''], UploadDecryptor::fieldPath('attachments[]'));
        self::assertSame(['a', 'b', ''], UploadDecryptor::fieldPath('a[b][]'));
        self::assertSame(['doc'], UploadDecryptor::fieldPath('doc'));
        self::assertNull(UploadDecryptor::fieldPath('a[b'));
        self::assertNull(UploadDecryptor::fieldPath('[x]'));
        $tree = [];
        UploadDecryptor::place($tree, ['a', ''], 1);
        UploadDecryptor::place($tree, ['a', ''], 2);
        UploadDecryptor::place($tree, ['b', 'c'], 3);
        self::assertSame(['a' => [1, 2], 'b' => ['c' => 3]], $tree);
    }

    public function testRoutePatterns(): void
    {
        $p = new RoutePatterns(['/api/v1/public/**', 'auth.login', 'webhooks.*']);
        self::assertTrue($p->matches('/api/v1/public/a/b'));
        self::assertFalse($p->matches('/api/v1/publicity'));
        self::assertTrue($p->matches('/x', 'auth.login'));
        self::assertFalse($p->matches('/auth.login'), 'a path never matches a name pattern');
        self::assertTrue($p->matches('/x', 'webhooks.stripe'));
        self::assertFalse($p->matches('/webhooks/stripe'));
        self::assertFalse($p->matches('/api/v1/notes', 'notes.index'));
        self::assertSame(['/a/*b'], (new RoutePatterns(['/a/*b', '/ok']))->invalid);
    }
}
