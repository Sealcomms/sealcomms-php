<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use RuntimeException;

/**
 * Thrown by a DownloadSource whose storage object disappeared; answered as a sealed 404 (SPEC 7.5).
 */
final class StorageObjectMissing extends RuntimeException
{
}
