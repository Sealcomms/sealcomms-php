<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;

/**
 * Segment of a download (SPEC 9.5): a missing segment means 0; anything but an integer in range is refused.
 */
final class SegmentBounds
{
    private function __construct(
        public readonly int $segment,
        public readonly int $segments,
        public readonly int $offset,
        public readonly int $length,
        public readonly int $firstBlock,
        public readonly bool $final,
    ) {
    }

    /**
     * @throws SealcommsException segment_out_of_range
     */
    public static function compute(int $size, int $segmentSize, mixed $segment, bool $present = true, int $blockSize = Protocol::BLOCK_SIZE): self
    {
        $n = $present ? $segment : 0;
        $segments = max(1, intdiv($size + $segmentSize - 1, $segmentSize));
        if (!is_int($n) || $n < 0 || $n >= $segments) {
            throw SealcommsException::of(ErrorCode::SegmentOutOfRange);
        }
        $offset = $n * $segmentSize;

        return new self($n, $segments, $offset, max(0, min($segmentSize, $size - $offset)), intdiv($offset, $blockSize), $n === $segments - 1);
    }

    /**
     * @return array{segments: int, offset: int, length: int, first_block: int, final: bool}
     */
    public function toArray(): array
    {
        return ['segments' => $this->segments, 'offset' => $this->offset, 'length' => $this->length, 'first_block' => $this->firstBlock, 'final' => $this->final];
    }
}
