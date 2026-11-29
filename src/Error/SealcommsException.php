<?php

declare(strict_types=1);

namespace Sealcomms\Error;

use RuntimeException;
use Throwable;

/**
 * A mechanism rejection carrying its error code. The message never contains secrets.
 */
final class SealcommsException extends RuntimeException
{
    public function __construct(
        public readonly ErrorCode $errorCode,
        public readonly ?string $reason = null,
        ?Throwable $previous = null,
    ) {
        parent::__construct($errorCode->value . ($reason !== null ? ': ' . $reason : ''), 0, $previous);
    }

    public static function of(ErrorCode $code, ?string $reason = null, ?Throwable $previous = null): self
    {
        return new self($code, $reason, $previous);
    }
}
