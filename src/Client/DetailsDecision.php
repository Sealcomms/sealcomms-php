<?php

declare(strict_types=1);

namespace Sealcomms\Client;

/**
 * Outcome of the details decision (SPEC 8.2): secure, plain or unavailable.
 */
final class DetailsDecision
{
    public const SECURE = 'secure';
    public const PLAIN = 'plain';
    public const UNAVAILABLE = 'unavailable';

    public function __construct(
        public readonly string $outcome,
        public readonly bool $verified,
        public readonly ?string $signingKeyId = null,
        public readonly ?int $signedAt = null,
        public readonly ?string $incident = null,
        public readonly ?string $keyId = null,
        public readonly ?string $publicKey = null,
        /** @var list<string>|null published exclusions (secure only) */
        public readonly ?array $excludedRoutes = null,
    ) {
    }

    /**
     * @return array<string, mixed> same shape as the vectors
     */
    public function toArray(): array
    {
        $out = ['outcome' => $this->outcome, 'verified' => $this->verified];
        if ($this->signingKeyId !== null) {
            $out['signing_key_id'] = $this->signingKeyId;
        }
        if ($this->signedAt !== null) {
            $out['signed_at'] = $this->signedAt;
        }
        if ($this->incident !== null) {
            $out['incident'] = $this->incident;
        }

        return $out;
    }
}
