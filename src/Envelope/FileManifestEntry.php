<?php

declare(strict_types=1);

namespace Sealcomms\Envelope;

use Sealcomms\Encoding\Base64;
use Sealcomms\Encoding\Json;
use Sealcomms\Protocol;

/**
 * Multipart manifest entry (SPEC 9.3).
 */
final class FileManifestEntry
{
    public function __construct(
        public readonly string $field,
        public readonly ?string $name,
        public readonly string $type,
        public readonly int $size,
        public readonly string $prefix,
        public readonly int $blockSize = Protocol::BLOCK_SIZE,
    ) {
    }

    /**
     * Strict parse of a received entry; null when any rule of SPEC 9.3 step 1 fails.
     */
    public static function fromArray(mixed $entry): ?self
    {
        if (!is_array($entry)) {
            return null;
        }
        $field = $entry['field'] ?? null;
        $size = $entry['size'] ?? null;
        $prefix = Base64::decodeLength($entry['prefix'] ?? null, Protocol::PREFIX_BYTES);
        if (!is_string($field) || $field === '' || !is_int($size) || $size < 0 || $prefix === null
            || ($entry['block_size'] ?? null) !== Protocol::BLOCK_SIZE) {
            return null;
        }
        $name = $entry['name'] ?? null;
        $type = $entry['type'] ?? null;

        return new self(
            $field,
            is_string($name) ? $name : null,
            is_string($type) && $type !== '' ? $type : 'application/octet-stream',
            $size,
            $prefix,
        );
    }

    public function toJson(): string
    {
        return '{"field":' . Json::encode($this->field)
            . ',"name":' . Json::encode($this->name)
            . ',"type":' . Json::encode($this->type)
            . ',"size":' . $this->size
            . ',"prefix":' . Json::encode(Base64::encode($this->prefix))
            . ',"block_size":' . $this->blockSize . '}';
    }
}
