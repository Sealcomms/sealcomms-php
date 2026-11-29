<?php

declare(strict_types=1);

namespace Sealcomms\Envelope;

use Sealcomms\Encoding\Json;
use Sealcomms\Protocol;

/**
 * Response envelope of SPEC 6.9.
 */
final class ResponseEnvelope
{
    public function __construct(
        public readonly string $rid,
        public readonly string $method,
        public readonly string $path,
        public readonly string $minute,
        public readonly int $status,
        public readonly string $dataJson = 'null',
        public readonly ?DownloadDescriptor $file = null,
        /** @var array<string, string> sealed host headers, lowercase names */
        public readonly array $headers = [],
    ) {
    }

    /**
     * Headers object: lowercase names in byte order, string values.
     *
     * @param array<string, string> $headers
     */
    public static function headersJson(array $headers): string
    {
        $sorted = [];
        foreach ($headers as $name => $value) {
            $sorted[strtolower((string) $name)] = (string) $value;
        }
        ksort($sorted, SORT_STRING);
        $parts = [];
        foreach ($sorted as $name => $value) {
            $parts[] = Json::encode((string) $name) . ':' . Json::encode($value);
        }

        return '{' . implode(',', $parts) . '}';
    }

    public function toJson(): string
    {
        return '{"v":' . Json::encode(Protocol::VERSION)
            . ',"rid":' . Json::encode($this->rid)
            . ',"method":' . Json::encode($this->method)
            . ',"path":' . Json::encode($this->path)
            . ',"minute":' . Json::encode($this->minute)
            . ',"status":' . $this->status
            . ',"headers":' . self::headersJson($this->headers)
            . ($this->file !== null ? ',"file":' . $this->file->toJson() : '')
            . ',"data":' . $this->dataJson . '}';
    }
}
