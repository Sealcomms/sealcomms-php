<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Clock\ClockInterface;
use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Crypto\Signatures;
use Sealcomms\Encoding\Base64;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Net\TrustedProxies;
use Sealcomms\RateLimit\RateLimiter;
use Sealcomms\Store\NonceStore;
use Sealcomms\Store\NonceStoreException;
use Sealcomms\Time\TimeFormat;

/**
 * Issues signed handshakes and consumes them exactly once (SPEC 5.2, 7.7).
 */
final class HandshakeService
{
    public function __construct(
        private readonly Config $config,
        private readonly ?NonceStore $store,
        private readonly RateLimiter $rateLimiter,
        private readonly ClockInterface $clock,
    ) {
    }

    /**
     * @return array{handshake: array{id: string, public_key: string, expires_at: string, signing_key_id: string|null, signature: string|null}}
     *
     * @param string|null $clientIp the client IP of SPEC 13.3; the rate key (IPv4, or IPv6 /64) is derived from it
     *
     * @throws SealcommsException not_enabled | misconfigured | rate_limited | replay_store_unavailable
     */
    public function issue(string $audience, ?string $clientIp): array
    {
        $state = $this->config->state($this->store);
        if ($state === TransportState::Plain) {
            throw SealcommsException::of(ErrorCode::NotEnabled);
        }
        if ($state === TransportState::Misconfigured || $this->store === null || $this->config->transportKey === null) {
            throw SealcommsException::of(ErrorCode::Misconfigured);
        }
        try {
            if (!$this->rateLimiter->attempt('sealcomms:handshake-ip:' . TrustedProxies::rateKey($clientIp), $this->config->handshakePerMinute, 60)) {
                throw SealcommsException::of(ErrorCode::RateLimited, 'per client');
            }
            $this->reserveOutstanding();
            $pair = sodium_crypto_box_keypair();
            $secret = sodium_crypto_box_secretkey($pair);
            $public = sodium_crypto_box_publickey($pair);
            sodium_memzero($pair);
            $id = Base64::urlEncode(random_bytes(32));
            $ttl = $this->config->handshakeTtl;
            $this->store->put(HandshakeStore::storeKey($id), HandshakeStore::encrypt($this->config->transportKey, $secret), $ttl);
            sodium_memzero($secret);
        } catch (NonceStoreException $e) {
            throw SealcommsException::of(ErrorCode::ReplayStoreUnavailable, null, $e);
        }
        $publicB64 = Base64::encode($public);
        $expiresAt = TimeFormat::format($this->clock->now()->getTimestamp() + $ttl);
        $signing = $this->config->signingKey();

        return ['handshake' => [
            'id' => $id,
            'public_key' => $publicB64,
            'expires_at' => $expiresAt,
            'signing_key_id' => $signing?->keyId(),
            'signature' => $signing === null ? null : Signatures::sign($signing, Signatures::handshakeMessage($id, $publicB64, $expiresAt, $audience)),
        ]];
    }

    /**
     * Atomic take of the handshake secret; a failed request still burns the handshake.
     *
     * @throws SealcommsException handshake_expired | replay_store_unavailable | misconfigured
     */
    public function consume(string $id): string
    {
        if ($this->store === null || $this->config->transportKey === null) {
            throw SealcommsException::of(ErrorCode::Misconfigured);
        }
        try {
            $value = $this->store->take(HandshakeStore::storeKey($id));
        } catch (NonceStoreException $e) {
            throw SealcommsException::of(ErrorCode::ReplayStoreUnavailable, null, $e);
        }
        $secret = $value === null ? null : HandshakeStore::decrypt($this->config->transportKey, $value);
        if ($secret === null) {
            throw SealcommsException::of(ErrorCode::HandshakeExpired);
        }
        try {
            $this->store->increment($this->outstandingKey(0), -1, 2 * $this->config->handshakeTtl);
        } catch (NonceStoreException) {
            // The counter is an estimate; a failed decrement only makes the cap stricter.
        }

        return $secret;
    }

    /**
     * Global cap SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING (SPEC 5.2). Estimate of the handshakes issued in the current and
     * previous TTL windows minus those consumed (decremented in the current window).
     *
     * @throws NonceStoreException
     */
    private function reserveOutstanding(): void
    {
        $ttl = 2 * $this->config->handshakeTtl;
        $current = $this->store->increment($this->outstandingKey(0), 1, $ttl);
        $previous = $this->store->increment($this->outstandingKey(-1), 0, $ttl);
        if (max(0, $current) + max(0, $previous) > $this->config->handshakeMaxOutstanding) {
            $this->store->increment($this->outstandingKey(0), -1, $ttl);
            throw SealcommsException::of(ErrorCode::RateLimited, 'outstanding cap');
        }
    }

    private function outstandingKey(int $offset): string
    {
        $window = intdiv($this->clock->now()->getTimestamp(), $this->config->handshakeTtl) + $offset;

        return 'sealcomms:handshake-outstanding:' . $window;
    }
}
