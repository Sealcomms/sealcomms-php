<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Client\BodyCarrier;
use Sealcomms\Client\DetailsDecider;
use Sealcomms\Client\HandshakeVerifier;
use Sealcomms\Client\PlainRouting;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Route\BffRouteAllowlist;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Route\RoutePattern;
use Sealcomms\Route\RoutePatterns;
use Sealcomms\Client\ResponseOpener;
use Sealcomms\Client\SessionSnapshot;
use Sealcomms\Crypto\FileBlocks;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Encoding\Base64;
use Sealcomms\Error\ClientException;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Server\EnvelopeCheck;
use Sealcomms\Server\PayloadOpener;
use Sealcomms\Server\SegmentBounds;
use Sealcomms\Server\RouteBinding;
use Sealcomms\Server\RouteRequest;
use Sealcomms\Tests\Support\Vectors;

final class NegativeTest extends TestCase
{
    public function testEveryKindIsCovered(): void
    {
        $known = ['open_request', 'open_response', 'verify_handshake', 'binding', 'details_decision', 'state_change', 'open_blocks', 'segment_bounds', 'manifest_check', 'plain_allowed', 'exclusions_cover', 'body_carrier'];
        foreach (Vectors::load('negative.json')['cases'] as $c) {
            self::assertContains($c['kind'], $known, $c['name']);
        }
    }

    public static function openRequest(): iterable
    {
        return Vectors::cases('negative.json', 'open_request');
    }

    #[DataProvider('openRequest')]
    public function testOpenRequest(array $c): void
    {
        $error = null;
        $opened = null;
        try {
            // The request path is checked against the limits before anything else (SPEC 4.6).
            if (!RoutePattern::withinLimits(PathNormalizer::normalize($c['request']['path']), true)) {
                throw SealcommsException::of(ErrorCode::RouteTooLong);
            }
            $opened = PayloadOpener::open(hex2bin($c['binding_hex']), $c['payload'], $c['now'], $c['skew_probe_minutes'] ?? 10);
            $r = $c['request'];
            RouteBinding::check(
                $opened,
                new RouteRequest($r['method'], $r['path'], $r['query'], $r['headers'] ?? []),
                $c['bff_secrets'] ?? [],
                $c['require_route_signature'] ?? false,
                $c['now'],
                isset($c['bff_routes']) ? new BffRouteAllowlist($c['bff_routes']) : null,
                array_key_exists('session_bff_client', $c),
                $c['session_bff_client'] ?? null,
            );
        } catch (SealcommsException $e) {
            $error = $e->errorCode->value;
        }
        if (isset($c['expect']['error'])) {
            self::assertSame($c['expect']['error'], $error);
        } else {
            self::assertNull($error);
            self::assertSame($c['expect']['minute'], $opened->minute);
        }
    }

    public static function openResponse(): iterable
    {
        return Vectors::cases('negative.json', 'open_response');
    }

    #[DataProvider('openResponse')]
    public function testOpenResponse(array $c): void
    {
        $error = null;
        try {
            $opened = ResponseOpener::open(hex2bin($c['binding_hex']), $c['payload'], $c['now'], $c['request']['nonce_b64'], $c['request']['method'], $c['request']['path'], $c['http_status']);
        } catch (ClientException $e) {
            $error = $e->error->value;
        }
        self::assertSame($c['expect']['error'] ?? null, $error);
        if (isset($c['expect']['status'])) {
            self::assertSame($c['expect']['status'], $opened->status());
        }
    }

    public static function verifyHandshake(): iterable
    {
        return Vectors::cases('negative.json', 'verify_handshake');
    }

    #[DataProvider('verifyHandshake')]
    public function testVerifyHandshake(array $c): void
    {
        self::assertSame($c['expect'], HandshakeVerifier::verify($c['handshake'], $c['pinned_keys'], $c['audience'], $c['now'], $c['dev'] ?? false)->toArray());
    }

    public static function binding(): iterable
    {
        return Vectors::cases('negative.json', 'binding');
    }

    #[DataProvider('binding')]
    public function testBinding(array $c): void
    {
        $error = null;
        try {
            Kdf::binding(hex2bin($c['server_ephemeral_secret_hex']), (string) Base64::decode($c['client_public_b64']), true);
        } catch (SealcommsException $e) {
            $error = $e->errorCode->value;
        }
        self::assertSame($c['expect']['error'], $error);
    }

    public static function detailsDecision(): iterable
    {
        return Vectors::cases('negative.json', 'details_decision');
    }

    #[DataProvider('detailsDecision')]
    public function testDetailsDecision(array $c): void
    {
        self::assertSame($c['expect'], DetailsDecider::decide($c['response'], $c['pinned_keys'], $c['audience'], $c['now'], $c['dev'] ?? false)->toArray());
    }

    public static function stateChange(): iterable
    {
        return Vectors::cases('negative.json', 'state_change');
    }

    #[DataProvider('stateChange')]
    public function testStateChange(array $c): void
    {
        $snapshot = new SessionSnapshot($c['snapshot']['state'], $c['snapshot']['key_id']);
        self::assertSame($c['expect']['ends_session'], $snapshot->isStateChange($c['current']['outcome'], $c['current']['key_id'] ?? null));
    }

    public static function segmentBounds(): iterable
    {
        return Vectors::cases('negative.json', 'segment_bounds');
    }

    #[DataProvider('segmentBounds')]
    public function testSegmentBounds(array $c): void
    {
        $error = null;
        $bounds = null;
        try {
            $bounds = SegmentBounds::compute($c['size'], $c['segment_size'], $c['segment'] ?? null, array_key_exists('segment', $c), $c['block_size']);
        } catch (SealcommsException $e) {
            $error = $e->errorCode->value;
        }
        if (isset($c['expect']['error'])) {
            self::assertSame($c['expect']['error'], $error);
        } else {
            self::assertNull($error);
            self::assertSame($c['expect'], $bounds->toArray());
        }
    }

    public static function manifestCheck(): iterable
    {
        return Vectors::cases('negative.json', 'manifest_check');
    }

    #[DataProvider('manifestCheck')]
    public function testManifestCheck(array $c): void
    {
        $error = null;
        try {
            EnvelopeCheck::check($c['carrier'], $c['envelope'], $c['parts']);
        } catch (SealcommsException $e) {
            $error = $e->errorCode->value;
        }
        self::assertSame($c['expect']['error'] ?? null, $error);
    }

    public static function plainAllowed(): iterable
    {
        return Vectors::cases('negative.json', 'plain_allowed');
    }

    #[DataProvider('plainAllowed')]
    public function testPlainAllowed(array $c): void
    {
        self::assertSame($c['expect']['allowed'], PlainRouting::allowedUnder($c['api_base'] ?? '', $c['published'], $c['local'], $c['path']));
    }

    public static function exclusionsCover(): iterable
    {
        return Vectors::cases('negative.json', 'exclusions_cover');
    }

    #[DataProvider('exclusionsCover')]
    public function testExclusionsCover(array $c): void
    {
        self::assertSame($c['expect']['covered'], (new RoutePatterns($c['excluded']))->covers($c['published']));
    }

    public static function bodyCarrier(): iterable
    {
        return Vectors::cases('negative.json', 'body_carrier');
    }

    #[DataProvider('bodyCarrier')]
    public function testBodyCarrier(array $c): void
    {
        self::assertSame($c['expect'], BodyCarrier::decide($c['content_type'], $c['body']));
    }

    public static function openBlocks(): iterable
    {
        return Vectors::cases('negative.json', 'open_blocks');
    }

    #[DataProvider('openBlocks')]
    public function testOpenBlocks(array $c): void
    {
        $error = null;
        $out = null;
        try {
            $out = FileBlocks::open(hex2bin($c['wire_hex']), hex2bin($c['file_key_hex']), Base64::decode($c['prefix_b64']), $c['first_block'], $c['block_size'], $c['expected_size'], $c['final']);
        } catch (SealcommsException $e) {
            $error = $e->errorCode->value;
        }
        if (isset($c['expect']['error'])) {
            self::assertSame($c['expect']['error'], $error);
        } else {
            self::assertNull($error);
            self::assertSame($c['expect']['plaintext_sha256'], hash('sha256', $out));
        }
    }
}
