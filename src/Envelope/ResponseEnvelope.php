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
    ) {
    }

    public function toJson(): string
    {
        return '{"v":' . Json::encode(Protocol::VERSION)
            . ',"rid":' . Json::encode($this->rid)
            . ',"method":' . Json::encode($this->method)
            . ',"path":' . Json::encode($this->path)
            . ',"minute":' . Json::encode($this->minute)
            . ',"status":' . $this->status
            . ($this->file !== null ? ',"file":' . $this->file->toJson() : '')
            . ',"data":' . $this->dataJson . '}';
    }
}
