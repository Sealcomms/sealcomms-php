<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Crypto\SecretBox;
use Sealcomms\Encoding\Base64;
use Sealcomms\Envelope\BodyDescriptor;
use Sealcomms\Envelope\FileManifestEntry;
use Sealcomms\Envelope\RequestEnvelope;
use Sealcomms\Server\PayloadOpener;
use Sealcomms\Tests\Support\Vectors;
use Sealcomms\Time\TimeFormat;

final class RequestEnvelopeTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('request-envelope.json');
    }

    #[DataProvider('cases')]
    public function testEnvelope(array $c): void
    {
        $binding = hex2bin($c['binding_hex']);
        $minute = TimeFormat::minute($c['timestamp']);
        self::assertSame($c['minute'], $minute);
        $key = Kdf::minuteKey($binding, $minute, Kdf::REQUEST);
        self::assertSame($c['minute_key_hex'], bin2hex($key));

        $files = null;
        if (isset($c['files'])) {
            $files = [];
            foreach ($c['files'] as $part => $entry) {
                $files[$part] = FileManifestEntry::fromArray($entry);
                self::assertNotNull($files[$part]);
            }
        }
        $body = isset($c['body']) ? BodyDescriptor::fromArray($c['body']) : null;
        $envelope = new RequestEnvelope($c['method'], $c['path'], $c['query'], $minute, $c['data_json'], $c['segment'] ?? null, $files, $body);
        $plaintext = $envelope->toJson();
        self::assertSame($c['plaintext'], $plaintext);
        self::assertSame($c['payload'], SecretBox::seal($plaintext, $key, Base64::decode($c['nonce_b64'])));

        $opened = PayloadOpener::open($binding, $c['payload'], $c['timestamp']);
        self::assertSame($c['method'], $opened->method());
        self::assertSame(json_decode($c['data_json'], true), $opened->data());
        self::assertSame($c['nonce_b64'], $opened->nonceBase64());
        if (isset($c['http_body']['request'])) {
            self::assertSame($c['payload'], $c['http_body']['request']);
        }
    }
}
