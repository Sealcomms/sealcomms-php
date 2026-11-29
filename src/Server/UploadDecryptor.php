<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Message\UploadedFileFactoryInterface;
use Psr\Http\Message\UploadedFileInterface;
use Sealcomms\Crypto\FileBlocks;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Envelope\BodyDescriptor;
use Sealcomms\Envelope\FileManifestEntry;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;

/**
 * Opens multipart file parts and raw sealed bodies into temporary files (SPEC 9.3, 9.4).
 */
final class UploadDecryptor
{
    public function __construct(
        private readonly StreamFactoryInterface $streams,
        private readonly UploadedFileFactoryInterface $uploads,
    ) {
    }

    /**
     * @param mixed $manifest the envelope "files" object
     * @param array<array-key, mixed> $parts uploaded files of the request, keyed by part name
     *
     * @return array<string, mixed> host file input tree built from each entry's field
     *
     * @throws SealcommsException file_manifest | file_invalid
     */
    public function openParts(mixed $manifest, array $parts, string $minuteKey, TempFiles $temp): array
    {
        $manifest ??= [];
        if (!is_array($manifest) || ($manifest !== [] && array_is_list($manifest))) {
            throw SealcommsException::of(ErrorCode::FileManifest, 'manifest');
        }
        $names = array_map('strval', array_keys($parts));
        $keys = array_map('strval', array_keys($manifest));
        sort($names);
        sort($keys);
        if ($names !== $keys) {
            throw SealcommsException::of(ErrorCode::FileManifest, 'parts differ from manifest');
        }
        $entries = [];
        foreach ($manifest as $part => $raw) {
            $entry = FileManifestEntry::fromArray($raw);
            if ($entry === null || self::fieldPath($entry->field) === null) {
                throw SealcommsException::of(ErrorCode::FileManifest, 'entry');
            }
            if (!$parts[$part] instanceof UploadedFileInterface) {
                throw SealcommsException::of(ErrorCode::FileManifest, 'part');
            }
            $entries[(string) $part] = $entry;
        }
        $tree = [];
        foreach ($entries as $part => $entry) {
            $file = $parts[$part];
            if ($file->getError() !== UPLOAD_ERR_OK) {
                throw SealcommsException::of(ErrorCode::FileInvalid, 'upload error');
            }
            $path = $this->openStream($file->getStream(), $minuteKey, $entry->prefix, $entry->size, $temp);
            $uploaded = $this->uploads->createUploadedFile(
                $this->streams->createStreamFromFile($path, 'r'),
                $entry->size,
                UPLOAD_ERR_OK,
                $entry->name,
                $entry->type,
            );
            self::place($tree, (array) self::fieldPath($entry->field), $uploaded);
        }

        return $tree;
    }

    /**
     * @return string path of the temporary file holding the plaintext body
     *
     * @throws SealcommsException file_manifest | file_invalid
     */
    public function openBody(mixed $descriptor, StreamInterface $body, string $minuteKey, TempFiles $temp): string
    {
        $desc = BodyDescriptor::fromArray($descriptor);
        if ($desc === null) {
            throw SealcommsException::of(ErrorCode::FileManifest, 'body descriptor');
        }

        return $this->openStream($body, $minuteKey, $desc->prefix, $desc->size, $temp);
    }

    private function openStream(StreamInterface $stream, string $minuteKey, string $prefix, int $size, TempFiles $temp): string
    {
        $path = $temp->create();
        $out = fopen($path, 'wb');
        $in = fopen('php://temp/maxmemory:1048576', 'w+b');
        if ($out === false || $in === false) {
            throw SealcommsException::of(ErrorCode::FileInvalid, 'temporary file');
        }
        $fileKey = Kdf::fileKey($minuteKey, $prefix);
        try {
            if ($stream->isSeekable()) {
                $stream->rewind();
            }
            $resource = $stream->detach();
            if (is_resource($resource)) {
                fclose($in);
                $in = $resource;
            } else {
                while (!$stream->eof()) {
                    $chunk = $stream->read(Protocol::BLOCK_SIZE + Protocol::BLOCK_OVERHEAD);
                    if ($chunk === '') {
                        break;
                    }
                    fwrite($in, $chunk);
                }
                rewind($in);
            }
            FileBlocks::openStream($in, $out, $fileKey, $prefix, 0, Protocol::BLOCK_SIZE, $size, true);
        } finally {
            sodium_memzero($fileKey);
            fclose($out);
            if (is_resource($in)) {
                fclose($in);
            }
        }

        return $path;
    }

    /**
     * Splits "a[b][]" into ["a", "b", ""]; null when not bracket syntax.
     *
     * @return list<string>|null
     */
    public static function fieldPath(string $field): ?array
    {
        if (preg_match('/^([^\[\]]+)((?:\[[^\[\]]*\])*)$/', $field, $m) !== 1) {
            return null;
        }
        $path = [$m[1]];
        if ($m[2] !== '') {
            preg_match_all('/\[([^\[\]]*)\]/', $m[2], $parts);
            foreach ($parts[1] as $segment) {
                $path[] = $segment;
            }
        }

        return $path;
    }

    /**
     * @param array<array-key, mixed> $tree
     * @param list<string> $path
     */
    public static function place(array &$tree, array $path, mixed $value): void
    {
        $key = array_shift($path);
        if ($path === []) {
            if ($key === '') {
                $tree[] = $value;
            } else {
                $tree[$key] = $value;
            }

            return;
        }
        if ($key === '') {
            $tree[] = [];
            $key = array_key_last($tree);
        } elseif (!isset($tree[$key]) || !is_array($tree[$key])) {
            $tree[$key] = [];
        }
        self::place($tree[$key], $path, $value);
    }
}
