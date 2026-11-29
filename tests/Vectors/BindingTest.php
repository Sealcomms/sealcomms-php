<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Encoding\Base64;
use Sealcomms\Tests\Support\Vectors;

final class BindingTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('binding.json');
    }

    #[DataProvider('cases')]
    public function testBindingFromBothSides(array $c): void
    {
        $client = hex2bin($c['client_secret_hex']);
        $server = hex2bin($c['server_ephemeral_secret_hex']);
        self::assertSame($c['client_public_b64'], Base64::encode(sodium_crypto_scalarmult_base($client)));
        self::assertSame($c['server_ephemeral_public_b64'], Base64::encode(sodium_crypto_scalarmult_base($server)));
        self::assertSame($c['shared_hex'], bin2hex(sodium_crypto_scalarmult($server, Base64::decode($c['client_public_b64']))));
        self::assertSame($c['binding_hex'], bin2hex(Kdf::binding($server, Base64::decode($c['client_public_b64']), true)));
        self::assertSame($c['binding_hex'], bin2hex(Kdf::binding($client, Base64::decode($c['server_ephemeral_public_b64']), false)));
    }
}
