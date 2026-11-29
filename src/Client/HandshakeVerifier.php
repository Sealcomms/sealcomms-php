<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Crypto\Signatures;
use Sealcomms\Encoding\Base64;
use Sealcomms\Time\TimeFormat;

/**
 * Handshake verification by a client (SPEC 8.4 steps 2-4).
 */
final class HandshakeVerifier
{
    /**
     * @param array<string, mixed> $handshake the "handshake" object of the answer
     * @param list<string>|string $pinnedKeys
     * @param int $now the client's corrected clock
     * @param bool $dev client dev mode: an unsigned handshake is accepted as unverified only without pins and with dev
     */
    public static function verify(array $handshake, array|string $pinnedKeys, string $audience, int $now, bool $dev = false): HandshakeVerification
    {
        foreach (['id', 'public_key', 'expires_at'] as $field) {
            if (!is_string($handshake[$field] ?? null)) {
                return HandshakeVerification::invalid();
            }
        }
        $expires = TimeFormat::parse($handshake['expires_at']);
        if ($expires === null || $expires <= $now || $expires > $now + 300) {
            return HandshakeVerification::invalid();
        }
        if (Base64::decodeLength($handshake['public_key'], 32) === null) {
            return HandshakeVerification::invalid();
        }
        $pinned = PinnedKeys::parse($pinnedKeys);
        if ($pinned === []) {
            return $dev ? HandshakeVerification::unverified() : HandshakeVerification::invalid();
        }
        $message = Signatures::handshakeMessage($handshake['id'], $handshake['public_key'], $handshake['expires_at'], $audience);
        $signer = Signatures::findSigner($message, $handshake['signature'] ?? null, $pinned);

        return $signer === null ? HandshakeVerification::invalid() : HandshakeVerification::ok($signer->keyId);
    }
}
