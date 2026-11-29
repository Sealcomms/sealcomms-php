<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Clock\ClockInterface;
use Sealcomms\Crypto\FileBlocks;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Crypto\SecretBox;
use Sealcomms\Envelope\DownloadDescriptor;
use Sealcomms\Envelope\ResponseEnvelope;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;
use Sealcomms\Time\TimeFormat;

/**
 * Seals JSON responses (SPEC 6.9) and download segments (SPEC 9.5).
 */
final class ResponseSealer
{
    public function __construct(private readonly ClockInterface $clock, private readonly int $segmentSize)
    {
    }

    /**
     * @return string payload R for {"response": R}
     */
    /**
     * @param array<string, string> $headers allowlisted host headers sealed into the envelope
     */
    public function sealJson(OpenedRequest $request, int $status, string $dataJson, array $headers = []): string
    {
        $minute = TimeFormat::minute($this->clock->now()->getTimestamp());
        $key = Kdf::minuteKey($request->binding, $minute, Kdf::RESPONSE);
        $envelope = new ResponseEnvelope($request->rid(), $request->method(), $request->path(), $minute, $status, $dataJson, null, $headers);
        $payload = SecretBox::seal($envelope->toJson(), $key);
        sodium_memzero($key);

        return $payload;
    }

    /**
     * @return array{envelope: string, body: string, descriptor: DownloadDescriptor}
     *
     * @throws SealcommsException segment_out_of_range
     * @throws StorageObjectMissing
     */
    public function sealSegment(OpenedRequest $request, DownloadSource $source, array $headers = []): array
    {
        $size = $source->size();
        $bounds = SegmentBounds::compute($size, $this->segmentSize, $request->segment(), array_key_exists('segment', $request->payload->envelope));
        [$segment, $segments, $offset, $length, $firstBlock] = [$bounds->segment, $bounds->segments, $bounds->offset, $bounds->length, $bounds->firstBlock];
        $prefix = random_bytes(Protocol::PREFIX_BYTES);
        $etag = $source->etag();
        $data = $source->read($offset, $length);
        if (strlen($data) !== $length) {
            throw new StorageObjectMissing('short read');
        }

        $minute = TimeFormat::minute($this->clock->now()->getTimestamp());
        $key = Kdf::minuteKey($request->binding, $minute, Kdf::RESPONSE);
        $descriptor = new DownloadDescriptor($source->name(), $source->type(), $size, $segment, $segments, $this->segmentSize, $firstBlock, $prefix, $etag);
        $envelope = new ResponseEnvelope($request->rid(), $request->method(), $request->path(), $minute, 200, 'null', $descriptor, $headers);
        $payload = SecretBox::seal($envelope->toJson(), $key);
        $fileKey = Kdf::fileKey($key, $prefix);
        $body = implode('', FileBlocks::seal($fileKey, $prefix, $data, $firstBlock, $bounds->final));
        sodium_memzero($fileKey);
        sodium_memzero($key);

        return ['envelope' => $payload, 'body' => $body, 'descriptor' => $descriptor];
    }
}
