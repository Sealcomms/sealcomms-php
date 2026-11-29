<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Client\ResponseOpener;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Crypto\SecretBox;
use Sealcomms\Encoding\Base64;
use Sealcomms\Envelope\DownloadDescriptor;
use Sealcomms\Envelope\ResponseEnvelope;
use Sealcomms\Tests\Support\Vectors;
use Sealcomms\Time\TimeFormat;

final class ResponseEnvelopeTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('response-envelope.json');
    }

    #[DataProvider('cases')]
    public function testEnvelope(array $c): void
    {
        $binding = hex2bin($c['binding_hex']);
        $minute = TimeFormat::minute($c['timestamp']);
        self::assertSame($c['minute'], $minute);
        $key = Kdf::minuteKey($binding, $minute, Kdf::RESPONSE);
        self::assertSame($c['minute_key_hex'], bin2hex($key));
        $file = isset($c['file']) ? DownloadDescriptor::fromArray($c['file']) : null;
        $envelope = new ResponseEnvelope($c['request_nonce_b64'], $c['request_method'], $c['request_path'], $minute, $c['status'], $c['data_json'], $file, $c['headers']);
        self::assertSame($c['plaintext'], $envelope->toJson());
        self::assertSame($c['payload'], SecretBox::seal($envelope->toJson(), $key, Base64::decode($c['nonce_b64'])));

        // Sealed JSON travels as HTTP 200; the envelope status is authoritative.
        $opened = ResponseOpener::open($binding, $c['payload'], $c['timestamp'], $c['request_nonce_b64'], $c['request_method'], $c['request_path'], 200);
        self::assertSame($c['status'], $opened->status());
        self::assertSame($c['headers'], $opened->headers());
        self::assertSame(json_decode($c['data_json'], true), $opened->data());
        if ($file !== null) {
            self::assertSame($c['file']['etag'], $opened->file()?->etag);
        }
    }
}
