<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Crypto\Signatures;
use Sealcomms\Keys\SigningKey;
use Sealcomms\Tests\Support\Vectors;

final class HandshakeTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('handshake.json');
    }

    #[DataProvider('cases')]
    public function testHandshakeMessageAndSignature(array $c): void
    {
        $h = $c['handshake'];
        $message = Signatures::handshakeMessage($h['id'], $h['public_key'], $h['expires_at'], $c['audience']);
        self::assertSame($c['message'], $message);
        self::assertSame($c['message_hex'], bin2hex($message));
        $key = SigningKey::fromBase64($c['signing_secret_key_b64']);
        self::assertSame($h['signature'], Signatures::sign($key, $message));
        self::assertSame($h['signing_key_id'], $key->keyId());
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/', $h['id']);
    }
}
