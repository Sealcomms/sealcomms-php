<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Clock\ClockInterface;
use Sealcomms\Crypto\FileBlocks;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Crypto\SecretBox;
use Sealcomms\Envelope\DownloadDescriptor;
use Sealcomms\Envelope\ResponseEnvelope;
use Sealcomms\Error\ErrorCode;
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
    public function sealJson(OpenedRequest $request, int $status, string $dataJson): string
    {
        $minute = TimeFormat::minute($this->clock->now()->getTimestamp());
        $key = Kdf::minuteKey($request->binding, $minute);
        $envelope = new ResponseEnvelope($request->rid(), $request->method(), $request->path(), $minute, $status, $dataJson);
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
    public function sealSegment(OpenedRequest $request, DownloadSource $source): array
    {
        $segment = $request->segment() ?? 0;
        $size = $source->size();
        $segments = max(1, intdiv($size + $this->segmentSize - 1, $this->segmentSize));
        if (!is_int($segment) || $segment < 0 || $segment >= $segments) {
            throw SealcommsException::of(ErrorCode::SegmentOutOfRange);
        }
        $offset = $segment * $this->segmentSize;
        $length = max(0, min($this->segmentSize, $size - $offset));
        $firstBlock = intdiv($offset, Protocol::BLOCK_SIZE);
        $prefix = random_bytes(Protocol::PREFIX_BYTES);
        $etag = $source->etag();
        $data = $source->read($offset, $length);
        if (strlen($data) !== $length) {
            throw new StorageObjectMissing('short read');
        }

        $minute = TimeFormat::minute($this->clock->now()->getTimestamp());
        $key = Kdf::minuteKey($request->binding, $minute);
        $descriptor = new DownloadDescriptor($source->name(), $source->type(), $size, $segment, $segments, $this->segmentSize, $firstBlock, $prefix, $etag);
        $envelope = new ResponseEnvelope($request->rid(), $request->method(), $request->path(), $minute, 200, 'null', $descriptor);
        $payload = SecretBox::seal($envelope->toJson(), $key);
        $fileKey = Kdf::fileKey($key, $prefix);
        $body = implode('', FileBlocks::seal($fileKey, $prefix, $data, $firstBlock, $segment === $segments - 1));
        sodium_memzero($fileKey);
        sodium_memzero($key);

        return ['envelope' => $payload, 'body' => $body, 'descriptor' => $descriptor];
    }
}
