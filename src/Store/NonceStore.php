<?php

declare(strict_types=1);

namespace Sealcomms\Store;

/**
 * Nonce store contract (NOTES 2.3, SPEC 13.4). Every failure throws NonceStoreException.
 */
interface NonceStore
{
    /**
     * Atomic set-if-absent with TTL; false when the key is already present.
     *
     * @throws NonceStoreException
     */
    public function add(string $key, int $ttlSeconds): bool;

    /**
     * @throws NonceStoreException
     */
    public function put(string $key, string $value, int $ttlSeconds): void;

    /**
     * Atomic get-and-delete: only one concurrent caller gets the value.
     *
     * @throws NonceStoreException
     */
    public function take(string $key): ?string;

    /**
     * Whether the store is shared by all API instances.
     */
    public function isShared(): bool;
}
