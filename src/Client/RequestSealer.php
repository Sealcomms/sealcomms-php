<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Crypto\FileBlocks;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Crypto\SecretBox;
use Sealcomms\Envelope\BodyDescriptor;
use Sealcomms\Envelope\RequestEnvelope;
use Sealcomms\Protocol;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Route\QueryNormalizer;
use Sealcomms\Time\TimeFormat;

/**
 * Seals requests as a client does (SPEC 6.8, 9.3). Used by PHP clients and by tests.
 */
final class RequestSealer
{
    /**
     * @param array<string, \Sealcomms\Envelope\FileManifestEntry>|null $files
     */
    public static function seal(
        string $binding,
        int $now,
        string $method,
        string $path,
        string $query = '',
        mixed $data = null,
        ?int $segment = null,
        ?array $files = null,
        ?BodyDescriptor $body = null,
        ?string $nonce = null,
    ): SealedRequest {
        if (!QueryNormalizer::namesValid($query)) {
            throw new \InvalidArgumentException('query names outside the grammar of SPEC 7.3 cannot be sealed');
        }
        $minute = TimeFormat::minute($now);
        $key = Kdf::minuteKey($binding, $minute, Kdf::REQUEST);
        $envelope = RequestEnvelope::withData(strtoupper($method), PathNormalizer::normalize($path), $query, $minute, $data, $segment, $files, $body);
        $nonce ??= random_bytes(Protocol::NONCE_BYTES);

        return new SealedRequest(SecretBox::seal($envelope->toJson(), $key, $nonce), $nonce, $minute, $key, $envelope);
    }

    /**
     * Seals a request with a body following the carrier rules of BodyCarrier: form and JSON bodies as data,
     * explicit non-JSON types as a raw sealed body (the wire is returned), anything else refused.
     *
     * @return array{sealed: SealedRequest, wire: string|null}
     *
     * @throws \InvalidArgumentException when the body cannot be sent without retyping it
     */
    public static function sealBody(string $binding, int $now, string $method, string $path, string $query, ?string $contentType, string $body): array
    {
        $decision = BodyCarrier::decide($contentType, $body);
        if ($decision['carrier'] === BodyCarrier::REFUSE) {
            throw new \InvalidArgumentException('the body cannot be sealed: invalid JSON or form names, or an untyped non-JSON body');
        }
        if ($decision['carrier'] === BodyCarrier::DATA) {
            return ['sealed' => self::seal($binding, $now, $method, $path, $query, $decision['data']), 'wire' => null];
        }
        $prefix = random_bytes(Protocol::PREFIX_BYTES);
        $sealed = self::seal($binding, $now, $method, $path, $query, null, null, null, new BodyDescriptor($prefix, strlen($body), $decision['type']));

        return ['sealed' => $sealed, 'wire' => self::sealFile($sealed->minuteKey, $prefix, $body)];
    }

    /**
     * Seals a whole file (index from 0, final) under the minute key of the carrying envelope.
     */
    public static function sealFile(string $minuteKey, string $prefix, string $content): string
    {
        return implode('', FileBlocks::seal(Kdf::fileKey($minuteKey, $prefix), $prefix, $content, 0, true));
    }
}
