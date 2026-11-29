<?php

declare(strict_types=1);

namespace Sealcomms\Route;

/**
 * Path normalization of SPEC 6.8: percent-encoding and case untouched, no query,
 * trailing "/" removed unless the path is "/".
 */
final class PathNormalizer
{
    public static function normalize(string $path): string
    {
        $path = explode('?', $path, 2)[0];
        $trimmed = rtrim($path, '/');

        return $trimmed === '' ? '/' : $trimmed;
    }
}
