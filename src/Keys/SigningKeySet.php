<?php

declare(strict_types=1);

namespace Sealcomms\Keys;

/**
 * Current / next / previous signing keys (SPEC 4.1, 13.6). Only the current key signs.
 */
final class SigningKeySet
{
    public function __construct(
        public readonly ?SigningKey $current = null,
        public readonly ?SigningKey $next = null,
        public readonly ?SigningPublicKey $previous = null,
    ) {
    }

    /**
     * Published public keys: current first, then next, then previous.
     *
     * @return list<SigningPublicKey>
     */
    public function publicKeys(): array
    {
        $keys = [];
        foreach ([$this->current?->public, $this->next?->public, $this->previous] as $key) {
            if ($key !== null) {
                $keys[] = $key;
            }
        }

        return $keys;
    }

    /**
     * @return list<string>
     */
    public function publicKeysBase64(): array
    {
        return array_map(static fn (SigningPublicKey $k): string => $k->base64(), $this->publicKeys());
    }

    public function pairwiseDistinct(): bool
    {
        $raw = array_map(static fn (SigningPublicKey $k): string => $k->publicKey, $this->publicKeys());

        return count(array_unique($raw)) === count($raw);
    }
}
