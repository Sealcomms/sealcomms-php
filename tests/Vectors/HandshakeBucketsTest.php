<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\TestCase;
use Sealcomms\Server\HandshakeBuckets;
use Sealcomms\Tests\Support\Vectors;

final class HandshakeBucketsTest extends TestCase
{
    public function testLimitsAndKeys(): void
    {
        $v = Vectors::load('handshake-buckets.json');
        foreach (['v4', 'v6'] as $family) {
            foreach ($v['shares'][$family] as $bits => $share) {
                self::assertSame($v['limits'][$family][$bits], HandshakeBuckets::limit($v['cap'], $share));
                self::assertSame($share, HandshakeBuckets::DEFAULT_SHARES[$family . '/' . $bits]);
            }
        }
        self::assertNotEmpty($v['cases']);
        foreach ($v['cases'] as $c) {
            self::assertSame($c['buckets'], HandshakeBuckets::keys($c['ip']), $c['ip']);
        }
    }
}
