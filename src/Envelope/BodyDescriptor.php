<?php

declare(strict_types=1);

namespace Sealcomms\Envelope;

use Sealcomms\Encoding\Base64;
use Sealcomms\Encoding\Json;
use Sealcomms\Protocol;

/**
 * Raw sealed body descriptor (SPEC 9.3); type is the original media type of the body.
 */
final class BodyDescriptor
{
    public function __construct(
        public readonly string $prefix,
        public readonly int $size,
        public readonly string $type = 'application/octet-stream',
        public readonly int $blockSize = Protocol::BLOCK_SIZE,
    ) {
    }

    public static function fromArray(mixed $body): ?self
    {
        if (!is_array($body)) {
            return null;
        }
        $prefix = Base64::decodeLength($body['prefix'] ?? null, Protocol::PREFIX_BYTES);
        $size = $body['size'] ?? null;
        $type = $body['type'] ?? null;
        if ($prefix === null || !is_int($size) || $size < 0 || ($body['block_size'] ?? null) !== Protocol::BLOCK_SIZE
            || !is_string($type) || $type === '') {
            return null;
        }

        return new self($prefix, $size, $type);
    }

    public function toJson(): string
    {
        return '{"prefix":' . Json::encode(Base64::encode($this->prefix))
            . ',"block_size":' . $this->blockSize
            . ',"size":' . $this->size
            . ',"type":' . Json::encode($this->type) . '}';
    }
}
