<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Http\Message\ResponseInterface;

/**
 * Decides whether a host response is a download and exposes it as a DownloadSource.
 */
interface FileResponseInspector
{
    /**
     * Null when the response is sealed as JSON.
     *
     * @throws StorageObjectMissing
     */
    public function inspect(ResponseInterface $response): ?DownloadSource;
}
