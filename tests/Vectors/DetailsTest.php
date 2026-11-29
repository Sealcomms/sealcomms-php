<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Crypto\Signatures;
use Sealcomms\Keys\KeyId;
use Sealcomms\Keys\SigningKey;
use Sealcomms\Tests\Support\Vectors;

final class DetailsTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('details.json');
    }

    #[DataProvider('cases')]
    public function testStatement(array $c): void
    {
        $d = $c['response']['sealcomms'];
        $s = $d['statement'];
        $message = Signatures::detailsMessage($s['state'], $s['key_id'], $s['public_key'], $s['signed_at'], $s['audience'], $s['params'], $s['exclusions']);
        self::assertSame($c['message'], $message);
        self::assertSame($c['message_hex'], bin2hex($message));
        $key = SigningKey::fromBase64($c['signing_secret_key_b64']);
        self::assertSame($s['signature'], Signatures::sign($key, $message));
        self::assertSame($s['state'], $d['state']);
        if ($d['state'] === 'secure') {
            self::assertSame($d['key_id'], KeyId::of(base64_decode($d['public_key'])));
            self::assertSame($d['key_id'], $s['key_id']);
            self::assertSame($s['params'], Signatures::paramsString($d['params']));
            self::assertSame($s['exclusions'], Signatures::exclusionsDigest($d['excluded_routes']));
        } else {
            self::assertSame('', $s['key_id']);
            self::assertSame('', $s['public_key']);
            self::assertSame('', $s['params']);
            self::assertSame('', $s['exclusions']);
            self::assertArrayNotHasKey('public_key', $d);
        }
    }
}
