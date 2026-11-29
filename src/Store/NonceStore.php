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
     * Atomically adds $delta to an integer counter (created at 0 with the TTL when absent) and returns the new value.
     *
     * @throws NonceStoreException
     */
    public function increment(string $key, int $delta, int $ttlSeconds): int;

    /**
     * Whether the store is shared by all API instances.
     */
    public function isShared(): bool;

    /**
     * Connection identity (driver, host, port, database index or path, user) for the dedication check of SPEC 4.5.
     * Never contains credentials other than the user name.
     */
    public function identity(): string;

    /**
     * The server's eviction policy (e.g. "noeviction"), or null when the server refuses to tell.
     *
     * @throws NonceStoreException
     */
    public function evictionPolicy(): ?string;
}
