<?php

declare(strict_types=1);

namespace Sealcomms\Envelope;

use Sealcomms\Encoding\Json;
use Sealcomms\Protocol;

/**
 * Request envelope of SPEC 6.8.
 */
final class RequestEnvelope
{
    /**
     * @param array<string, FileManifestEntry>|null $files
     * @param string $dataJson the sender's serialization of data ("null" when there is none)
     */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly string $query,
        public readonly string $minute,
        public readonly string $dataJson = 'null',
        public readonly ?int $segment = null,
        public readonly ?array $files = null,
        public readonly ?BodyDescriptor $body = null,
    ) {
    }

    public static function withData(string $method, string $path, string $query, string $minute, mixed $data, ?int $segment = null, ?array $files = null, ?BodyDescriptor $body = null): self
    {
        return new self($method, $path, $query, $minute, Json::encode($data), $segment, $files, $body);
    }

    /**
     * Exact sender serialization (field order of SPEC 6.8).
     */
    public function toJson(): string
    {
        $json = '{"v":' . Json::encode(Protocol::VERSION)
            . ',"method":' . Json::encode($this->method)
            . ',"path":' . Json::encode($this->path)
            . ',"query":' . Json::encode($this->query)
            . ',"minute":' . Json::encode($this->minute);
        if ($this->segment !== null) {
            $json .= ',"segment":' . $this->segment;
        }
        if ($this->files !== null) {
            $parts = [];
            foreach ($this->files as $part => $entry) {
                $parts[] = Json::encode((string) $part) . ':' . $entry->toJson();
            }
            $json .= ',"files":{' . implode(',', $parts) . '}';
        }
        if ($this->body !== null) {
            $json .= ',"body":' . $this->body->toJson();
        }

        return $json . ',"data":' . $this->dataJson . '}';
    }
}
