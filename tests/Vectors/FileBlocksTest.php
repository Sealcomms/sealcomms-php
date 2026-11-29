<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Crypto\FileBlocks;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Encoding\Base64;
use Sealcomms\Tests\Support\Vectors;

final class FileBlocksTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('file-blocks.json');
    }

    #[DataProvider('cases')]
    public function testBlocks(array $c): void
    {
        $prefix = Base64::decode($c['prefix_b64']);
        $key = Kdf::fileKey(hex2bin($c['minute_key_hex']), $prefix);
        self::assertSame($c['file_key_hex'], bin2hex($key));
        $p = $c['plaintext'];
        $data = $p['pattern'] === 'empty' ? '' : Vectors::pattern($p['length'], $p['seed']);
        if (isset($p['range'])) {
            $data = substr($data, $p['range'][0], $p['range'][1] - $p['range'][0]);
        }
        self::assertSame($c['plaintext_sha256'], hash('sha256', $data));
        self::assertSame($c['plain_length'], strlen($data));
        self::assertSame($c['first_block_nonce_hex'], bin2hex(FileBlocks::nonce($prefix, $c['first_block'])));

        $blocks = FileBlocks::seal($key, $prefix, $data, $c['first_block'], $c['final'], $c['block_size']);
        $wire = implode('', $blocks);
        self::assertCount($c['block_count'], $blocks);
        self::assertSame($c['wire_length'], strlen($wire));
        self::assertSame($c['wire_length'], FileBlocks::wireLength(strlen($data), $c['block_size']));
        self::assertSame($c['wire_sha256'], hash('sha256', $wire));
        if (isset($c['wire_hex'])) {
            self::assertSame($c['wire_hex'], bin2hex($wire));
        }
        if (isset($c['first_wire_block_sha256'])) {
            self::assertSame($c['first_wire_block_sha256'], hash('sha256', $blocks[0]));
            self::assertSame($c['first_wire_block_head_hex'], bin2hex(substr($blocks[0], 0, 48)));
            self::assertSame($c['last_wire_block_sha256'], hash('sha256', $blocks[count($blocks) - 1]));
        }
        self::assertSame($data, FileBlocks::open($wire, $key, $prefix, $c['first_block'], $c['block_size'], strlen($data), $c['final']));

        $in = fopen('php://memory', 'w+b');
        fwrite($in, $wire);
        rewind($in);
        $out = fopen('php://memory', 'w+b');
        self::assertSame(strlen($data), FileBlocks::openStream($in, $out, $key, $prefix, $c['first_block'], $c['block_size'], strlen($data), $c['final']));
        rewind($out);
        self::assertSame($data, stream_get_contents($out));
    }
}
