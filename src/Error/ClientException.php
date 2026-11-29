<?php

declare(strict_types=1);

namespace Sealcomms\Error;

use RuntimeException;

final class ClientException extends RuntimeException
{
    public function __construct(public readonly ClientError $error, ?string $reason = null)
    {
        parent::__construct($error->value . ($reason !== null ? ': ' . $reason : ''));
    }
}
