<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use Nyholm\Psr7\Response;
use Nyholm\Psr7\Stream;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Client\RequestSealer;
use Sealcomms\Client\ResponseOpener;
use Sealcomms\Crypto\FileBlocks;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Envelope\FileManifestEntry;
use Sealcomms\Server\DownloadSource;
use Sealcomms\Server\FileResponseInspector;
use Sealcomms\Server\StorageObjectMissing;
use Sealcomms\Tests\Support\Harness;
use Sealcomms\Tests\Support\Vectors;

final class FilesTest extends TestCase
{
    public function testMultipartUploadIsDecryptedAndTempFilesRemoved(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $one = Vectors::pattern(70000, 1);
        $two = '';
        $p1 = random_bytes(16);
        $p2 = random_bytes(16);
        $files = [
            'f0' => new FileManifestEntry('attachments[]', 'résumé.pdf', 'application/pdf', strlen($one), $p1),
            'f1' => new FileManifestEntry('meta[empty]', 'empty.txt', 'text/plain', 0, $p2),
        ];
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'POST', '/api/v1/notes/7/attachments', '', ['description' => ' Attachment '], null, $files);
        $request = $h->request('POST', '/api/v1/notes/7/attachments', [
            'authorization' => 'Bearer tok',
            'content-type' => 'multipart/form-data; boundary=x',
            'x-sealcomms-nonce' => $sealed->nonceBase64(),
        ])->withParsedBody(['request' => $sealed->payload, 'stray' => 'ignored'])->withUploadedFiles([
            'f0' => $h->factory->createUploadedFile(Stream::create(RequestSealer::sealFile($sealed->minuteKey, $p1, $one)), null, UPLOAD_ERR_OK, 'blob', 'application/octet-stream'),
            'f1' => $h->factory->createUploadedFile(Stream::create(RequestSealer::sealFile($sealed->minuteKey, $p2, $two)), null, UPLOAD_ERR_OK, 'blob', 'application/octet-stream'),
        ]);
        $paths = [];
        $h->handler->respond = static function (ServerRequestInterface $r) use (&$paths) {
            $file = $r->getUploadedFiles()['attachments'][0];
            $paths[] = $file->getStream()->getMetadata('uri');

            return new Response(201, ['content-type' => 'application/json'], json_encode([
                'name' => $file->getClientFilename(),
                'type' => $file->getClientMediaType(),
                'sha' => hash('sha256', (string) $file->getStream()),
                'empty' => $r->getUploadedFiles()['meta']['empty']->getSize(),
                'parsed' => $r->getParsedBody(),
            ]));
        };
        $response = $h->send($request);
        self::assertSame(200, $response->getStatusCode());
        $opened = $h->open($binding, $sealed, $response);
        self::assertSame(201, $opened->status());
        $data = $opened->data();
        self::assertSame(['name' => 'résumé.pdf', 'type' => 'application/pdf', 'sha' => hash('sha256', $one), 'empty' => 0, 'parsed' => ['description' => 'Attachment']], $data);
        self::assertFileDoesNotExist($paths[0]);
    }

    public function testMultipartManifestAndBlockFailures(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $prefix = random_bytes(16);
        $content = 'hello';
        $send = function (array $files, array $parts, ?callable $wire = null) use ($h, $binding, $prefix, $content) {
            $sealed = RequestSealer::seal($binding, Harness::NOW, 'POST', '/api/v1/up', '', null, null, $files);
            $uploaded = [];
            foreach ($parts as $name) {
                $blocks = RequestSealer::sealFile($sealed->minuteKey, $prefix, $content);
                $uploaded[$name] = $h->factory->createUploadedFile(Stream::create($wire ? $wire($blocks) : $blocks));
            }
            $request = $h->request('POST', '/api/v1/up', ['authorization' => 'Bearer tok', 'content-type' => 'multipart/form-data; boundary=x'])
                ->withParsedBody(['request' => $sealed->payload])->withUploadedFiles($uploaded);

            return Harness::errorCode($h->send($request));
        };
        $entry = new FileManifestEntry('doc', 'a.txt', 'text/plain', strlen($content), $prefix);
        self::assertSame('file_manifest', $send(['f0' => $entry], ['f0', 'f1']));
        self::assertSame('file_manifest', $send(['f0' => new FileManifestEntry('doc[', 'a', 'text/plain', 5, $prefix)], ['f0']));
        self::assertSame('file_manifest', $send(['f0' => new FileManifestEntry('doc', 'a', 'text/plain', 5, $prefix, 64)], ['f0']));
        self::assertSame('file_invalid', $send(['f0' => new FileManifestEntry('doc', 'a', 'text/plain', 6, $prefix)], ['f0']));
        self::assertSame('file_invalid', $send(['f0' => $entry], ['f0'], static fn (string $w) => substr($w, 0, -1)));
        self::assertSame('file_invalid', $h->listener->last()->type->value);
        self::assertSame('plain_body', Harness::errorCode($h->send($h->request('POST', '/api/v1/up', ['authorization' => 'Bearer tok', 'content-type' => 'multipart/form-data; boundary=x'])->withParsedBody(['title' => 'x']))));
    }

    public function testRawSealedBody(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $content = Vectors::pattern(100, 3);
        $result = $h->rawUpload('tok', $binding, 'PUT', '/api/v1/notes/7/content', $content, ['mode' => 'replace']);
        self::assertSame(200, $result['response']->getStatusCode());
        $data = $h->open($binding, $result['sealed'], $result['response'])->data();
        self::assertSame(100, $data['body_length']);
        self::assertSame(['mode' => 'replace'], $data['parsed']);
    }

    public function testSegmentedDownload(): void
    {
        $h = new Harness(['segment_mib' => 1]);
        $binding = $h->login('tok')['binding'];
        $content = Vectors::pattern(1048576 + 70000, 5);
        $h->handler->respond = static fn () => new Response(200, ['content-type' => 'application/pdf', 'content-disposition' => "attachment; filename*=UTF-8''r%C3%A9sum%C3%A9%20final.pdf"], $content);

        $assembled = '';
        $etags = [];
        foreach ([0, 1] as $n) {
            $result = $h->sealed('tok', $binding, 'GET', '/api/v1/files/3', null, [], null, $n);
            $response = $result['response'];
            self::assertSame(200, $response->getStatusCode());
            self::assertSame('application/octet-stream', $response->getHeaderLine('content-type'));
            self::assertSame('no-store', $response->getHeaderLine('cache-control'));
            self::assertFalse($response->hasHeader('content-disposition'));
            $wire = (string) $response->getBody();
            self::assertSame((string) strlen($wire), $response->getHeaderLine('content-length'));
            $opened = ResponseOpener::open($binding, $response->getHeaderLine('x-sealcomms-envelope'), Harness::NOW, $result['sealed']->nonceBase64(), 'GET', '/api/v1/files/3', 200);
            $file = $opened->file();
            self::assertNotNull($file);
            self::assertSame('résumé final.pdf', $file->name);
            self::assertSame('application/pdf', $file->type);
            self::assertSame(strlen($content), $file->size);
            self::assertSame(2, $file->segments);
            self::assertSame($n, $file->segment);
            self::assertSame($n * 16, $file->firstBlock);
            self::assertSame(1048576, $file->segmentSize);
            $etags[] = $file->etag;
            $length = $n === 0 ? 1048576 : 70000;
            $assembled .= FileBlocks::open($wire, Kdf::fileKey($opened->minuteKey, $file->prefix), $file->prefix, $file->firstBlock, 65536, $length, $n === 1);
        }
        self::assertSame($content, $assembled);
        self::assertSame($etags[0], $etags[1]);
        self::assertSame(substr(hash('sha256', $content), 0, 32), $etags[0]);

        $out = $h->sealed('tok', $binding, 'GET', '/api/v1/files/3', null, [], null, 2);
        self::assertSame('segment_out_of_range', Harness::errorCode($out['response']));
        self::assertSame('segment_out_of_range', $h->listener->last()->type->value);
    }

    public function testEmptyAndEtaggedDownloads(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $h->handler->respond = static fn () => new Response(200, ['content-disposition' => 'attachment; filename="empty.bin"', 'etag' => 'W/"abc123"'], '');
        $result = $h->sealed('tok', $binding, 'GET', '/api/v1/files/empty', null, [], null, 0);
        $opened = ResponseOpener::open($binding, $result['response']->getHeaderLine('x-sealcomms-envelope'), Harness::NOW, $result['sealed']->nonceBase64(), 'GET', '/api/v1/files/empty', 200);
        $file = $opened->file();
        self::assertSame(['empty.bin', 0, 1, 'abc123', 'application/octet-stream'], [$file->name, $file->size, $file->segments, $file->etag, $file->type]);
        self::assertSame('', FileBlocks::open((string) $result['response']->getBody(), Kdf::fileKey($opened->minuteKey, $file->prefix), $file->prefix, 0, 65536, 0, true));

        $h->handler->respond = static fn () => new Response(200, ['content-type' => 'application/json', 'content-disposition' => 'attachment; filename="x.json"'], '{broken');
        $json = $h->sealed('tok', $binding, 'GET', '/api/v1/export.json');
        self::assertFalse($json['response']->hasHeader('x-sealcomms-envelope'), 'a JSON-typed response is never a download');
        self::assertSame('{broken', $h->open($binding, $json['sealed'], $json['response'])->data());

        $h->handler->respond = static fn () => new Response(200, ['content-type' => 'text/csv'], "a,b\n1,2\n");
        $csv = $h->sealed('tok', $binding, 'GET', '/api/v1/export.csv');
        self::assertTrue($csv['response']->hasHeader('x-sealcomms-envelope'), 'a 2xx non-JSON body is a download');
    }

    public function testMissingStorageObjectIsSealed404(): void
    {
        $inspector = new class implements FileResponseInspector {
            public function inspect(\Psr\Http\Message\ResponseInterface $response): ?DownloadSource
            {
                throw new StorageObjectMissing('gone');
            }
        };
        $h = new Harness();
        $server = new \Sealcomms\Server\SealcommsServer($h->config, $h->store, $h->sessions, null, $h->clock, null, null, $inspector);
        $h->middleware = new \Sealcomms\Http\SealcommsMiddleware($server, $h->factory, $h->factory, $h->factory);
        $binding = $h->login('tok')['binding'];
        $result = $h->sealed('tok', $binding, 'GET', '/api/v1/files/9');
        self::assertSame(200, $result['response']->getStatusCode());
        $opened = $h->open($binding, $result['sealed'], $result['response']);
        self::assertSame(404, $opened->status());
        self::assertNull($opened->data());
    }
}
