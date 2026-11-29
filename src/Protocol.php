<?php

declare(strict_types=1);

namespace Sealcomms;

/**
 * Fixed parameters of sealcomms-v1.
 */
final class Protocol
{
    public const VERSION = 'sealcomms-v1';
    public const NONCE_BYTES = 24;
    public const MAC_BYTES = 16;
    public const MIN_PAYLOAD_BYTES = self::NONCE_BYTES + self::MAC_BYTES;
    public const BLOCK_SIZE = 65536;
    public const BLOCK_OVERHEAD = 17;
    public const PREFIX_BYTES = 16;
    public const WINDOW_MINUTES = 1;
    public const MIB = 1048576;

    public const HEADER_PROOF = 'x-sealcomms-proof';
    public const HEADER_NONCE = 'x-sealcomms-nonce';
    public const HEADER_ENVELOPE = 'x-sealcomms-envelope';
    public const HEADER_ERROR = 'x-sealcomms-error';
    public const HEADER_CLIENT = 'x-sealcomms-client';
    public const HEADER_ROUTE = 'x-sealcomms-route';
    public const HEADER_ROUTE_SIGNATURE = 'x-sealcomms-route-signature';

    public const LABEL_BINDING = 'sealcomms-v1/binding';
    public const LABEL_MINUTE = 'sealcomms-v1/minute/';
    public const LABEL_FILE = 'sealcomms-v1/file/';
    public const LABEL_HANDSHAKE_STORE = 'sealcomms-v1/handshake-store';

    public const BFF_CLIENT_ID_PATTERN = '/^[a-z0-9][a-z0-9_-]{0,31}$/';
    public const BFF_SECRET_MIN_BYTES = 32;

    private function __construct()
    {
    }
}
