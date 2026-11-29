<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * File response introspection for segmented downloads (SPEC 9.5, NOTES 2.6).
 */
interface DownloadSource
{
    /**
     * @throws StorageObjectMissing
     */
    public function size(): int;

    public function name(): ?string;

    public function type(): string;

    /**
     * Identical for every segment of the same content.
     *
     * @throws StorageObjectMissing
     */
    public function etag(): string;

    /**
     * @throws StorageObjectMissing
     */
    public function read(int $offset, int $length): string;
}
