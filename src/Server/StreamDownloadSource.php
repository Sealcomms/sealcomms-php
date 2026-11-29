<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Http\Message\StreamInterface;

/**
 * DownloadSource over a PSR-7 stream. Non-seekable or unsized streams are buffered into php://temp.
 */
final class StreamDownloadSource implements DownloadSource
{
    private StreamInterface|null $stream;
    /** @var resource|null */
    private $buffer = null;
    private ?int $size = null;
    private ?string $etag;

    /** @var array<string, string> */
    private static array $digests = [];

    public function __construct(StreamInterface $stream, private readonly ?string $name, private readonly string $type, ?string $etag = null)
    {
        $this->stream = $stream;
        $this->etag = $etag !== null ? self::validEtag($etag) : null;
        if ($stream->isSeekable() && $stream->getSize() !== null) {
            $this->size = $stream->getSize();
        } else {
            $this->bufferAll();
        }
    }

    public function size(): int
    {
        return (int) $this->size;
    }

    public function name(): ?string
    {
        return $this->name;
    }

    public function type(): string
    {
        return $this->type;
    }

    /**
     * The etag (SPEC 9.5): the host-provided tag (version id or strong entity tag) when given; otherwise a digest
     * of the content, computed at most once per source. For local files the digest is also cached in the process,
     * keyed by device, inode, size, mtime and ctime, but only for files not changed in the last two seconds: PHP has no
     * nanosecond ctime, and a later write always moves ctime past the cached key.
     */
    public function etag(): string
    {
        if ($this->etag !== null) {
            return $this->etag;
        }
        $fileKey = $this->fileKey();
        if ($fileKey !== null && isset(self::$digests[$fileKey])) {
            return $this->etag = self::$digests[$fileKey];
        }
        $context = hash_init('sha256');
        $offset = 0;
        while ($offset < $this->size()) {
            $chunk = $this->read($offset, 1048576);
            if ($chunk === '') {
                break;
            }
            hash_update($context, $chunk);
            $offset += strlen($chunk);
        }
        $this->etag = substr(hash_final($context), 0, 32);
        if ($fileKey !== null && $fileKey === $this->fileKey()) {
            if (count(self::$digests) >= 256) {
                array_shift(self::$digests);
            }
            self::$digests[$fileKey] = $this->etag;
        }

        return $this->etag;
    }

    /**
     * Cache key of a local file that has not changed for two seconds, or null.
     */
    private function fileKey(): ?string
    {
        $uri = $this->stream?->getMetadata('uri');
        $wrapper = $this->stream?->getMetadata('wrapper_type');
        if (!is_string($uri) || ($wrapper !== 'plainfile' && $wrapper !== null) || !is_file($uri)) {
            return null;
        }
        clearstatcache(true, $uri);
        $stat = @stat($uri);
        if ($stat === false || max($stat['mtime'], $stat['ctime']) > time() - 2) {
            return null;
        }

        return implode(':', [$stat['dev'], $stat['ino'], $stat['size'], $stat['mtime'], $stat['ctime']]);
    }

    public function read(int $offset, int $length): string
    {
        if ($length <= 0) {
            return '';
        }
        if ($this->buffer !== null) {
            fseek($this->buffer, $offset);
            $out = '';
            while (strlen($out) < $length && !feof($this->buffer)) {
                $piece = fread($this->buffer, $length - strlen($out));
                if ($piece === false || $piece === '') {
                    break;
                }
                $out .= $piece;
            }

            return $out;
        }
        $stream = $this->stream;
        $stream->seek($offset);
        $out = '';
        while (strlen($out) < $length && !$stream->eof()) {
            $piece = $stream->read($length - strlen($out));
            if ($piece === '') {
                break;
            }
            $out .= $piece;
        }

        return $out;
    }

    /**
     * An etag is 1..128 printable ASCII characters (SPEC 9.5); any other tag is replaced by its digest.
     */
    public static function validEtag(string $etag): string
    {
        return preg_match('/^[\x21-\x7e]{1,128}$/', $etag) === 1 ? $etag : substr(hash('sha256', $etag), 0, 32);
    }

    private function bufferAll(): void
    {
        $buffer = fopen('php://temp/maxmemory:8388608', 'w+b');
        if ($buffer === false) {
            throw new \RuntimeException('sealcomms: cannot buffer the download');
        }
        $stream = $this->stream;
        if ($stream->isSeekable()) {
            $stream->rewind();
        }
        $size = 0;
        while (!$stream->eof()) {
            $chunk = $stream->read(1048576);
            if ($chunk === '') {
                break;
            }
            fwrite($buffer, $chunk);
            $size += strlen($chunk);
        }
        $this->buffer = $buffer;
        $this->size = $size;
        $this->stream = null;
    }
}
