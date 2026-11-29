<?php

declare(strict_types=1);

namespace Sealcomms\Health;

final class HealthItem
{
    public const OK = 'ok';
    public const WARN = 'warn';
    public const FAIL = 'fail';
    public const INFO = 'info';

    public function __construct(
        public readonly string $name,
        public readonly string $status,
        public readonly string $message,
    ) {
    }

    /**
     * @return array{name: string, status: string, message: string}
     */
    public function toArray(): array
    {
        return ['name' => $this->name, 'status' => $this->status, 'message' => $this->message];
    }
}
