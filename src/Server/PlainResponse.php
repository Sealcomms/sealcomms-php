<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Encoding\Json;

/**
 * Framework-neutral response produced by the core services; adapters convert it to their own type.
 */
final class PlainResponse
{
    /**
     * @param array<string, string> $headers lower-case names
     */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
    ) {
    }

    /**
     * @param array<string, string> $headers
     */
    public static function json(int $status, mixed $body, array $headers = []): self
    {
        $text = is_string($body) ? $body : Json::encode($body);

        return new self($status, ['content-type' => 'application/json', 'cache-control' => 'no-store'] + $headers, $text);
    }
}
