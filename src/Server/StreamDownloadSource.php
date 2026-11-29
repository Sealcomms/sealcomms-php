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
     * Stable tag without reading the content when the stream is a local file (path, size and modification time);
     * other streams (generated content already in memory) fall back to a digest of the content.
     */
    public function etag(): string
    {
        if ($this->etag === null && $this->stream !== null) {
            $uri = $this->stream->getMetadata('uri');
            $wrapper = $this->stream->getMetadata('wrapper_type');
            if (is_string($uri) && ($wrapper === 'plainfile' || $wrapper === null) && is_file($uri)) {
                clearstatcache(true, $uri);
                $this->etag = substr(hash('sha256', (realpath($uri) ?: $uri) . "\n" . filesize($uri) . "\n" . filemtime($uri)), 0, 32);
            }
        }
        if ($this->etag === null) {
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
        }

        return $this->etag;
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
