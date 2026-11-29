<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Keys\KeyId;
use Sealcomms\Keys\SigningKey;
use Sealcomms\Keys\TransportKey;
use Sealcomms\Tests\Support\Vectors;

final class KeyIdsTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('key-ids.json');
    }

    #[DataProvider('cases')]
    public function testKeyId(array $c): void
    {
        if ($c['kind'] === 'x25519') {
            $key = TransportKey::fromBase64($c['secret_key_b64']);
            self::assertSame($c['public_key_b64'], $key->publicKeyBase64());
            self::assertSame($c['key_id'], $key->keyId);
        } else {
            $fromSeed = SigningKey::fromSeed(hex2bin($c['seed_hex']));
            self::assertSame($c['secret_key_b64'], base64_encode($fromSeed->secretKey()));
            $key = SigningKey::fromBase64($c['secret_key_b64']);
            self::assertSame($c['public_key_b64'], $key->public->base64());
            self::assertSame($c['key_id'], $key->keyId());
        }
        self::assertSame($c['key_id'], KeyId::of(base64_decode($c['public_key_b64'])));
    }
}
