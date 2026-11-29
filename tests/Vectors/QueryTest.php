<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\TestCase;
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
        foreach ($v['equal'] as $c) {
            self::assertSame($c['equal'], QueryNormalizer::equals($c['a'], $c['b']), $c['a'] . ' vs ' . $c['b']);
        }
    }
}
