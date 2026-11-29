<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;

/**
 * Incremental implementation of SPEC 9.4: feed wire chunks of up to block_size + 17 bytes, then finish().
 */
final class BlockReader
{
    private int $index;
    private bool $ended = false;
    private int $count = 0;
    private int $total = 0;
    private readonly int $step;

    public function __construct(
        private readonly string $fileKey,
        private readonly string $prefix,
        int $firstBlock,
        private readonly int $blockSize,
        private readonly ?int $expectedSize,
        private readonly bool $final,
    ) {
        $this->index = $firstBlock;
        $this->step = $blockSize + Protocol::BLOCK_OVERHEAD;
        if (strlen($prefix) !== Protocol::PREFIX_BYTES) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'prefix');
        }
    }

    public function block(string $chunk): string
    {
        if ($this->ended) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'data after the last block');
        }
        $plain = sodium_crypto_secretbox_open($chunk, FileBlocks::nonce($this->prefix, $this->index++), $this->fileKey);
        if ($plain === false || $plain === '' || ($plain[0] !== "\x00" && $plain[0] !== "\x01")) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'block');
        }
        $last = $plain[0] === "\x01";
        $data = substr($plain, 1);
        if (strlen($data) > $this->blockSize) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'block size');
        }
        if (!$last && strlen($chunk) !== $this->step) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'short block');
        }
        if ($last && !$this->final) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'final flag');
        }
        $this->ended = $last;
        $this->count++;
        $this->total += strlen($data);
        if ($this->expectedSize !== null && $this->total > $this->expectedSize) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'size');
        }

        return $data;
    }

    /**
     * @return int total plaintext length
     */
    public function finish(): int
    {
        if ($this->count === 0 || ($this->final && !$this->ended) || ($this->expectedSize !== null && $this->total !== $this->expectedSize)) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'end of stream');
        }

        return $this->total;
    }
}
