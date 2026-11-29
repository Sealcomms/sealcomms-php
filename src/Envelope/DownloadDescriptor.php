<?php

declare(strict_types=1);

namespace Sealcomms\Envelope;

use Sealcomms\Encoding\Base64;
use Sealcomms\Encoding\Json;
use Sealcomms\Protocol;

/**
 * Download descriptor carried in the response envelope "file" field (SPEC 9.5).
 */
final class DownloadDescriptor
{
    public function __construct(
        public readonly ?string $name,
        public readonly string $type,
        public readonly int $size,
        public readonly int $segment,
        public readonly int $segments,
        public readonly int $segmentSize,
        public readonly int $firstBlock,
        public readonly string $prefix,
        public readonly string $etag,
        public readonly int $blockSize = Protocol::BLOCK_SIZE,
    ) {
    }

    public static function fromArray(mixed $d): ?self
    {
        if (!is_array($d)) {
            return null;
        }
        foreach (['size', 'segment', 'segments', 'segment_size', 'first_block', 'block_size'] as $field) {
            if (!is_int($d[$field] ?? null) || $d[$field] < 0) {
                return null;
            }
        }
        $prefix = Base64::decodeLength($d['prefix'] ?? null, Protocol::PREFIX_BYTES);
        $name = $d['name'] ?? null;
        if ($prefix === null || !is_string($d['type'] ?? null) || !is_string($d['etag'] ?? null) || ($name !== null && !is_string($name))) {
            return null;
        }

        return new self($name, $d['type'], $d['size'], $d['segment'], $d['segments'], $d['segment_size'], $d['first_block'], $prefix, $d['etag'], $d['block_size']);
    }

    public function toJson(): string
    {
        return '{"name":' . Json::encode($this->name)
            . ',"type":' . Json::encode($this->type)
            . ',"size":' . $this->size
            . ',"segment":' . $this->segment
            . ',"segments":' . $this->segments
            . ',"segment_size":' . $this->segmentSize
            . ',"first_block":' . $this->firstBlock
            . ',"block_size":' . $this->blockSize
            . ',"prefix":' . Json::encode(Base64::encode($this->prefix))
            . ',"etag":' . Json::encode($this->etag) . '}';
    }
}
