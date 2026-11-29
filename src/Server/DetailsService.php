<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Clock\ClockInterface;
use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Crypto\Signatures;
use Sealcomms\Protocol;
use Sealcomms\Store\NonceStore;
use Sealcomms\Time\TimeFormat;

/**
 * Details answer with the signed statement of SPEC 5.1 and 6.5. Never cached.
 */
final class DetailsService
{
    public function __construct(
        private readonly Config $config,
        private readonly ?NonceStore $store,
        private readonly ClockInterface $clock,
    ) {
    }

    /**
     * @return array{sealcomms: array<string, mixed>}
     */
    public function build(string $audience): array
    {
        $now = $this->clock->now()->getTimestamp();
        $state = $this->config->state($this->store);
        $time = TimeFormat::format($now);
        $details = [
            'version' => Protocol::VERSION,
            'state' => $state->value,
            'server_time' => $time,
        ];
        $keyId = '';
        $publicKey = '';
        $params = '';
        $exclusions = '';
        $signing = $this->config->signingKey();
        if ($state === TransportState::Secure && $this->config->transportKey !== null) {
            $keyId = $this->config->transportKey->keyId;
            $publicKey = $this->config->transportKey->publicKeyBase64();
            $details['key_id'] = $keyId;
            $details['public_key'] = $publicKey;
            // Without a signing key (development only) the id is an empty string so dev-mode clients can parse it.
            $details['signing_key_id'] = $signing?->keyId() ?? '';
            $details['signing_keys'] = $this->config->signingKeys->publicKeysBase64();
            $details['params'] = [
                'block_size' => Protocol::BLOCK_SIZE,
                'segment_size' => $this->config->segmentSize(),
                'parallel_segments' => $this->config->parallelSegments,
                'window_minutes' => Protocol::WINDOW_MINUTES,
                'nonce_bytes' => Protocol::NONCE_BYTES,
                'replay_ttl' => $this->config->replayTtl,
            ];
            $details['excluded_routes'] = array_values(array_map('trim', $this->config->publishedExclusions->patterns));
            $params = (string) Signatures::paramsString($details['params']);
            $exclusions = (string) Signatures::exclusionsDigest($details['excluded_routes']);
        }
        if ($signing !== null) {
            $details['statement'] = [
                'state' => $state->value,
                'key_id' => $keyId,
                'public_key' => $publicKey,
                'signed_at' => $time,
                'audience' => $audience,
                'params' => $params,
                'exclusions' => $exclusions,
                'signing_key_id' => $signing->keyId(),
                'signature' => Signatures::sign($signing, Signatures::detailsMessage($state->value, $keyId, $publicKey, $time, $audience, $params, $exclusions)),
            ];
        }

        return ['sealcomms' => $details];
    }

    public function respond(string $audience): PlainResponse
    {
        return PlainResponse::json(200, $this->build($audience));
    }
}
