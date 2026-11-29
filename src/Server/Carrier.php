<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * The selected wire carrier of a protected request (SPEC 5.5, 7.2.1).
 */
final class Carrier
{
    public const JSON = 'json';
    public const MULTIPART = 'multipart';
    public const PROOF = 'proof';

    public function __construct(
        public readonly string $kind,
        public readonly string $payload,
        public readonly bool $hasBody = false,
    ) {
    }
}
