<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use RuntimeException;

/**
 * Loads the sealcomms-spec vectors from the dev dependency, or from SEALCOMMS_VECTORS_DIR / ../sealcomms-spec.
 */
final class Vectors
{
    public static function dir(): string
    {
        $candidates = array_filter([
            getenv('SEALCOMMS_VECTORS_DIR') ?: null,
            dirname(__DIR__, 2) . '/vendor/santosalan/sealcomms-spec/vectors',
            dirname(__DIR__, 3) . '/sealcomms-spec/vectors',
        ]);
        foreach ($candidates as $dir) {
            if (is_file($dir . '/negative.json')) {
                return $dir;
            }
        }
        throw new RuntimeException('sealcomms-spec vectors not found');
    }

    /**
     * @return array<string, mixed>
     */
    public static function load(string $file): array
    {
        $data = json_decode((string) file_get_contents(self::dir() . '/' . $file), true, 512, JSON_THROW_ON_ERROR);
        if (($data['spec'] ?? null) !== 'sealcomms-v1') {
            throw new RuntimeException($file . ': wrong spec tag');
        }

        return $data;
    }

    /**
     * @return iterable<string, array{0: array<string, mixed>}>
     */
    public static function cases(string $file, ?string $kind = null): iterable
    {
        foreach (self::load($file)['cases'] as $case) {
            if ($kind === null || ($case['kind'] ?? null) === $kind) {
                yield $case['name'] ?? (string) ($case['time'] ?? count([])) => [$case];
            }
        }
    }

    public static function pattern(int $length, int $seed): string
    {
        $out = '';
        for ($i = 0; $i < $length; $i++) {
            $out .= chr(($i * 31 + 7 + $seed) & 0xff);
        }

        return $out;
    }
}
