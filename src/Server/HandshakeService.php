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
            $reserved = $this->reserveOutstanding($clientIp);
            $pair = sodium_crypto_box_keypair();
            $secret = sodium_crypto_box_secretkey($pair);
            $public = sodium_crypto_box_publickey($pair);
            sodium_memzero($pair);
            $id = Base64::urlEncode(random_bytes(32));
            $ttl = $this->config->handshakeTtl;
            $this->store->put(HandshakeStore::storeKey($id), HandshakeStore::encrypt($this->config->transportKey, $secret), $ttl);
            $this->store->put(HandshakeStore::storeKey($id) . ':buckets', json_encode($reserved, JSON_THROW_ON_ERROR), $ttl);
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
        if ($value !== null) {
            $this->release($id);
        }
        $secret = $value === null ? null : HandshakeStore::decrypt($this->config->transportKey, $value);
        if ($secret === null) {
            throw SealcommsException::of(ErrorCode::HandshakeExpired);
        }

        return $secret;
    }

    /**
     * Global cap SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING and its prefix buckets (SPEC 5.2). Each counter is the number of
     * handshakes issued in the current and previous TTL windows minus those consumed (decremented in the window they
     * were issued in, recorded beside the handshake). Counter keys expire after two windows.
     *
     * @return array{w: int, b: list<string>} what to decrement on consumption
     *
     * @throws NonceStoreException
     */
    private function reserveOutstanding(?string $clientIp): array
    {
        $ttl = 2 * $this->config->handshakeTtl;
        $cap = $this->config->handshakeMaxOutstanding;
        $limits = ['all' => $cap];
        foreach (HandshakeBuckets::keys($clientIp) as $bucket) {
            $limits[$bucket] = HandshakeBuckets::limit($cap, $this->config->handshakePrefixShares[HandshakeBuckets::prefixOf($bucket)]);
        }
        $window = $this->window();
        $taken = [];
        foreach ($limits as $bucket => $limit) {
            $current = $this->store->increment($this->outstandingKey($bucket, $window), 1, $ttl);
            $taken[] = $bucket;
            $previous = $this->store->increment($this->outstandingKey($bucket, $window - 1), 0, $ttl);
            if (max(0, $current) + max(0, $previous) > $limit) {
                foreach ($taken as $undo) {
                    $this->store->increment($this->outstandingKey($undo, $window), -1, $ttl);
                }
                throw SealcommsException::of(ErrorCode::RateLimited, $bucket === 'all' ? 'outstanding cap' : 'prefix share');
            }
        }

        return ['w' => $window, 'b' => array_keys($limits)];
    }

    private function release(string $id): void
    {
        try {
            $meta = $this->store->take(HandshakeStore::storeKey($id) . ':buckets');
            $meta = $meta === null ? null : json_decode($meta, true);
            if (!is_array($meta) || !is_int($meta['w'] ?? null) || !is_array($meta['b'] ?? null)) {
                return;
            }
            foreach ($meta['b'] as $bucket) {
                $this->store->increment($this->outstandingKey((string) $bucket, $meta['w']), -1, 2 * $this->config->handshakeTtl);
            }
        } catch (NonceStoreException) {
            // The counters are estimates; a failed decrement only makes the cap stricter until the window ends.
        }
    }

    private function window(): int
    {
        return intdiv($this->clock->now()->getTimestamp(), $this->config->handshakeTtl);
    }

    private function outstandingKey(string $bucket, int $window): string
    {
        return 'sealcomms:handshake-outstanding:' . $bucket . ':' . $window;
    }
}
