<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Sealcomms\Client\RequestSealer;
use Sealcomms\Incident\FileIncidentStateStore;
use Sealcomms\Incident\IncidentStateStores;
use Sealcomms\Incident\InMemoryIncidentStateStore;
use Sealcomms\Route\QueryNormalizer;
use Sealcomms\Tests\Support\Harness;

final class ThirdReviewTest extends TestCase
{
    public function testQueryOrderKeepsPairsOfOneBase(): void
    {
        self::assertFalse(QueryNormalizer::equals('a=1&a[]=2', 'a[]=2&a=1'));
        self::assertFalse(QueryNormalizer::equals('r[0]=admin&r[]=user', 'r[]=user&r[0]=admin'));
        self::assertTrue(QueryNormalizer::equals('b=1&a[x]=2', 'a[x]=2&b=1'));
    }

    public function testBodyCarrierWhenSealing(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $form = RequestSealer::sealBody($binding, Harness::NOW, 'POST', '/api/v1/notes', '', 'application/x-www-form-urlencoded', 'title=a+b&tags[]=x');
        self::assertNull($form['wire']);
        $request = $h->request('POST', '/api/v1/notes', ['authorization' => 'Bearer tok', 'content-type' => 'application/json'], json_encode(['request' => $form['sealed']->payload]));
        $h->send($request);
        self::assertSame(['title' => 'a b', 'tags' => ['x']], $h->handler->last->getParsedBody());

        $raw = RequestSealer::sealBody($binding, Harness::NOW, 'PUT', '/api/v1/notes/7/content', '', 'text/plain', '{"stays":"text"}');
        self::assertNotNull($raw['wire']);
        self::assertSame('text/plain', $raw['sealed']->envelope->body?->type);

        foreach ([[null, 'hello'], ['application/json', '{"x":'], ['application/x-www-form-urlencoded', 'a.b=1']] as [$type, $body]) {
            try {
                RequestSealer::sealBody($binding, Harness::NOW, 'POST', '/api/v1/notes', '', $type, $body);
                self::fail('sealed ' . $body);
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testExpiredClaimIsWonByOneProcess(): void
    {
        $dir = sys_get_temp_dir() . '/sealcomms-race-' . bin2hex(random_bytes(6));
        new FileIncidentStateStore($dir);
        file_put_contents($dir . '/' . hash('sha256', 'k'), (string) (time() - 5));
        $script = sprintf(
            '<?php require %s; $s = new Sealcomms\Incident\FileIncidentStateStore(%s);'
            . ' usleep(200000 - (int) (microtime(true) * 1e6) %% 200000); echo $s->claim("k", 60) ? "1" : "0";',
            var_export(dirname(__DIR__, 2) . '/vendor/autoload.php', true),
            var_export($dir, true),
        );
        $file = tempnam(sys_get_temp_dir(), 'sealcomms-claim');
        file_put_contents($file, $script);
        $processes = [];
        $pipes = [];
        for ($i = 0; $i < 10; $i++) {
            $processes[$i] = proc_open([PHP_BINARY, $file], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipe);
            $pipes[$i] = $pipe;
        }
        $wins = 0;
        foreach ($processes as $i => $process) {
            $wins += (int) stream_get_contents($pipes[$i][1]);
            proc_close($process);
        }
        unlink($file);
        self::assertSame(1, $wins, 'exactly one process claims an expired key');
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }

    public function testDefaultDirectoryCannotBeHijacked(): void
    {
        $base = sys_get_temp_dir() . '/sealcomms-home-' . bin2hex(random_bytes(6));
        mkdir($base, 0700);
        $savedHome = getenv('HOME');
        $savedRuntime = getenv('XDG_RUNTIME_DIR');
        putenv('XDG_RUNTIME_DIR');
        putenv('HOME=' . $base);
        try {
            self::assertInstanceOf(FileIncidentStateStore::class, IncidentStateStores::default(null, false, null, 'scope-a'));
            self::assertDirectoryExists($base . '/.cache/sealcomms-' . substr(hash('sha256', 'scope-a'), 0, 12));

            // Another user pre-creating the next locations (simulated by a non-private mode) only makes them skipped.
            $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : 'u';
            $suffix = '-' . substr(hash('sha256', 'scope-b'), 0, 12);
            mkdir($base . '/.cache/sealcomms' . $suffix, 0755);
            $tmp = sys_get_temp_dir() . '/sealcomms-' . $uid . $suffix;
            @mkdir($tmp, 0755);
            chmod($tmp, 0755);
            self::assertInstanceOf(InMemoryIncidentStateStore::class, IncidentStateStores::default(null, false, null, 'scope-b'), 'no startup failure, no shared directory');
            rmdir($tmp);

            $this->expectException(\RuntimeException::class);
            IncidentStateStores::default($base . '/.cache/sealcomms' . $suffix);
        } finally {
            putenv($savedHome === false ? 'HOME' : 'HOME=' . $savedHome);
            if ($savedRuntime !== false) {
                putenv('XDG_RUNTIME_DIR=' . $savedRuntime);
            }
            exec('rm -rf ' . escapeshellarg($base));
        }
    }

    public function testExplicitDirectoryFromConfig(): void
    {
        $dir = sys_get_temp_dir() . '/sealcomms-explicit-' . bin2hex(random_bytes(6));
        $h = new Harness(['incident_state_dir' => $dir], false, null, [], true, null);
        self::assertSame($dir, $h->config->incidentStateDir);
        $server = new \Sealcomms\Server\SealcommsServer($h->config, $h->store, $h->sessions);
        self::assertDirectoryExists($dir);
        self::assertSame(0700, fileperms($dir) & 0777);
        unset($server);
        exec('rm -rf ' . escapeshellarg($dir));
    }
}
