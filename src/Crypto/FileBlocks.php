<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;

/**
 * Block format of SPEC 9.2 and the opening procedure of 9.4.
 */
final class FileBlocks
{
    public static function nonce(string $prefix, int $index): string
    {
        return $prefix . pack('J', $index);
    }

    public static function wireLength(int $plainLength, int $blockSize = Protocol::BLOCK_SIZE): int
    {
        return $plainLength + max(1, intdiv($plainLength + $blockSize - 1, $blockSize)) * Protocol::BLOCK_OVERHEAD;
    }

    /**
     * Seals a run of plaintext into blocks starting at absolute index $firstBlock.
     * The last block carries flag 0x01 only when $final.
     *
     * @return list<string>
     */
    public static function seal(string $fileKey, string $prefix, string $data, int $firstBlock, bool $final, int $blockSize = Protocol::BLOCK_SIZE): array
    {
        $blocks = [];
        foreach (self::sealIterator($fileKey, $prefix, (static function () use ($data, $blockSize) {
            $length = strlen($data);
            if ($length === 0) {
                yield '';

                return;
            }
            for ($offset = 0; $offset < $length; $offset += $blockSize) {
                yield substr($data, $offset, $blockSize);
            }
        })(), $firstBlock, $final) as $block) {
            $blocks[] = $block;
        }

        return $blocks;
    }

    /**
     * Seals chunks lazily; each chunk except the last must be exactly one block of data.
     *
     * @param iterable<string> $chunks
     *
     * @return \Generator<int, string>
     */
    public static function sealIterator(string $fileKey, string $prefix, iterable $chunks, int $firstBlock, bool $final): \Generator
    {
        $index = $firstBlock;
        $pending = null;
        foreach ($chunks as $chunk) {
            if ($pending !== null) {
                yield sodium_crypto_secretbox("\x00" . $pending, self::nonce($prefix, $index++), $fileKey);
            }
            $pending = $chunk;
        }
        $pending ??= '';
        yield sodium_crypto_secretbox(($final ? "\x01" : "\x00") . $pending, self::nonce($prefix, $index), $fileKey);
    }

    /**
     * Opens a whole run of blocks held in memory.
     *
     * @throws SealcommsException file_invalid
     */
    public static function open(string $wire, string $fileKey, string $prefix, int $firstBlock, int $blockSize, ?int $expectedSize, bool $final): string
    {
        $reader = new BlockReader($fileKey, $prefix, $firstBlock, $blockSize, $expectedSize, $final);
        $out = '';
        $step = $blockSize + Protocol::BLOCK_OVERHEAD;
        for ($offset = 0, $length = strlen($wire); $offset < $length; $offset += $step) {
            $out .= $reader->block(substr($wire, $offset, $step));
        }
        $reader->finish();

        return $out;
    }

    /**
     * Opens a block stream from a PHP stream resource into a writable resource.
     *
     * @param resource $in
     * @param resource $out
     *
     * @throws SealcommsException file_invalid
     */
    public static function openStream($in, $out, string $fileKey, string $prefix, int $firstBlock, int $blockSize, ?int $expectedSize, bool $final): int
    {
        $reader = new BlockReader($fileKey, $prefix, $firstBlock, $blockSize, $expectedSize, $final);
        $step = $blockSize + Protocol::BLOCK_OVERHEAD;
        while (true) {
            $chunk = self::readExactly($in, $step);
            if ($chunk === '') {
                break;
            }
            $data = $reader->block($chunk);
            if ($data !== '' && fwrite($out, $data) !== strlen($data)) {
                throw SealcommsException::of(ErrorCode::FileInvalid, 'write failed');
            }
        }

        return $reader->finish();
    }

    /**
     * @param resource $in
     */
    private static function readExactly($in, int $length): string
    {
        $buffer = '';
        while (strlen($buffer) < $length && !feof($in)) {
            $piece = fread($in, $length - strlen($buffer));
            if ($piece === false || $piece === '') {
                if (feof($in)) {
                    break;
                }
                continue;
            }
            $buffer .= $piece;
        }

        return $buffer;
    }
}
