<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\TestCase;
use Sealcomms\Route\InvalidRoutePatternException;
use Sealcomms\Route\RoutePattern;
use Sealcomms\Route\RoutePatterns;
use Sealcomms\Tests\Support\Vectors;

final class RoutePatternsTest extends TestCase
{
    public function testMatching(): void
    {
        $v = Vectors::load('route-patterns.json');
        self::assertNotEmpty($v['cases']);
        foreach ($v['cases'] as $c) {
            $isPath = $c['subject_type'] === 'path';
            $label = $c['pattern'] . ' ~ ' . $c['subject_type'] . ':' . $c['subject'];
            self::assertSame($c['match'], RoutePattern::compile($c['pattern'])->match($c['subject'], $isPath) !== null, $label);
            $list = new RoutePatterns([$c['pattern']]);
            self::assertSame($c['match'], $isPath ? $list->matches($c['subject']) : $list->matches('/unrelated/path', $c['subject']), $label);
        }
    }

    public function testLimits(): void
    {
        foreach (Vectors::load('route-patterns.json')['limits'] as $c) {
            self::assertSame($c['expect'] === 'ok', RoutePattern::withinLimits($c['subject'], $c['subject_type'] === 'path'), $c['name']);
        }
    }

    public function testPathologicalPatternsAreLinear(): void
    {
        foreach (Vectors::load('route-patterns.json')['pathological'] as $c) {
            $start = hrtime(true);
            $matched = RoutePattern::compile($c['pattern'])->match($c['subject'], $c['subject_type'] === 'path') !== null;
            self::assertLessThan(50_000_000, hrtime(true) - $start, $c['pattern']);
            self::assertSame($c['match'], $matched, $c['pattern']);
        }
        // Worst case of the old backtracking matcher: 64 segments, a failing tail, repeated 1000 times.
        $pattern = RoutePattern::compile('/a/**/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/b');
        $subject = '/' . implode('/', array_fill(0, 64, 'a'));
        $start = hrtime(true);
        for ($i = 0; $i < 1000; $i++) {
            self::assertNull($pattern->match($subject, true));
        }
        self::assertLessThan(500_000_000, hrtime(true) - $start, '1000 worst-case matches stay well under a second');
    }

    public function testCaptures(): void
    {
        foreach (Vectors::load('route-patterns.json')['captures'] as $c) {
            self::assertSame($c['valid'], RoutePattern::captureValid($c['value']), $c['value']);
        }
    }

    public function testInvalidPatterns(): void
    {
        foreach (Vectors::load('route-patterns.json')['invalid'] as $pattern) {
            try {
                RoutePattern::compile($pattern);
                self::fail('accepted invalid pattern ' . $pattern);
            } catch (InvalidRoutePatternException) {
                self::addToAssertionCount(1);
            }
            self::assertSame([$pattern], (new RoutePatterns([$pattern]))->invalid);
        }
    }
}
