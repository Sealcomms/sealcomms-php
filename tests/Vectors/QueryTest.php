<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\TestCase;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Route\QueryNormalizer;
use Sealcomms\Tests\Support\Vectors;

final class QueryTest extends TestCase
{
    public function testNormalization(): void
    {
        $v = Vectors::load('query.json');
        foreach ($v['cases'] as $c) {
            self::assertSame($c['normalized'], QueryNormalizer::normalize($c['query']), $c['name']);
        }
        self::assertNotEmpty($v['paths']);
        foreach ($v['paths'] as $c) {
            self::assertSame($c['normalized'], PathNormalizer::normalize($c['path']), $c['path']);
        }
        foreach ($v['equal'] as $c) {
            self::assertSame($c['equal'], QueryNormalizer::equals($c['a'], $c['b']), $c['a'] . ' vs ' . $c['b']);
        }
    }
}
