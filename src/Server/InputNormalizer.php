<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * Host input normalization re-run over the decrypted input (SPEC 7.6). Must be idempotent
 * and must leave the fields named in $passwordFields untouched.
 */
interface InputNormalizer
{
    /**
     * @param list<string> $passwordFields
     */
    public function normalize(mixed $input, array $passwordFields): mixed;
}
