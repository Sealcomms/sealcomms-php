<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

/**
 * Fixed key material taken from vectors/key-ids.json.
 */
final class Keys
{
    public static function transport(): string
    {
        return self::byName('transport_key')['secret_key_b64'];
    }

    public static function signingCurrent(): string
    {
        return self::byName('signing_current')['secret_key_b64'];
    }

    public static function signingCurrentPublic(): string
    {
        return self::byName('signing_current')['public_key_b64'];
    }

    public static function signingNext(): string
    {
        return self::byName('signing_next')['secret_key_b64'];
    }

    public static function signingNextPublic(): string
    {
        return self::byName('signing_next')['public_key_b64'];
    }

    public static function rogue(): string
    {
        return self::byName('signing_rogue_not_pinned')['secret_key_b64'];
    }

    /**
     * @return array<string, mixed>
     */
    public static function byName(string $name): array
    {
        foreach (Vectors::load('key-ids.json')['cases'] as $case) {
            if ($case['name'] === $name) {
                return $case;
            }
        }
        throw new \RuntimeException($name);
    }
}
