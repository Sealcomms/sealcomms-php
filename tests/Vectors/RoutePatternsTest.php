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
