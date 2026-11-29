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
        $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : 'u';
        $created = [];
        try {
            self::assertInstanceOf(FileIncidentStateStore::class, IncidentStateStores::default(null, false, null, 'scope-a'));
            self::assertDirectoryExists($base . '/.cache/sealcomms-' . substr(hash('sha256', 'scope-a'), 0, 12));

            // The home location is taken by someone else (not private) and the predictable temp name is pre-created:
            // the HMAC-named temporary directory is still used, so the state stays shared.
            $suffix = '-' . substr(hash('sha256', 'scope-b'), 0, 12);
            mkdir($base . '/.cache/sealcomms' . $suffix, 0755);
            $predictable = sys_get_temp_dir() . '/sealcomms-' . $uid . $suffix;
            if (@mkdir($predictable, 0755)) {
                $created[] = $predictable;
            }
            $secret = random_bytes(32);
            $store = IncidentStateStores::default(null, false, null, 'scope-b', $secret);
            self::assertInstanceOf(FileIncidentStateStore::class, $store);
            $tagged = sys_get_temp_dir() . '/sealcomms-' . $uid . '-' . substr(hash_hmac('sha256', 'sealcomms-v1/incident-state-dir|' . $uid . '|scope-b', $secret), 0, 24) . $suffix;
            self::assertDirectoryExists($tagged);
            self::assertSame(0700, fileperms($tagged) & 0777);
            $created[] = $tagged;

            // Without a usable location the state is in memory.
            self::assertInstanceOf(InMemoryIncidentStateStore::class, IncidentStateStores::default(null, false, null, 'scope-b'));

            $this->expectException(\RuntimeException::class);
            IncidentStateStores::default($base . '/.cache/sealcomms' . $suffix);
        } finally {
            putenv($savedHome === false ? 'HOME' : 'HOME=' . $savedHome);
            if ($savedRuntime !== false) {
                putenv('XDG_RUNTIME_DIR=' . $savedRuntime);
            }
            exec('rm -rf ' . escapeshellarg($base));
            foreach ($created as $dir) {
                exec('rm -rf ' . escapeshellarg($dir));
            }
        }
    }

    public function testFallbackToMemoryRaisesAnIncident(): void
    {
        $savedHome = getenv('HOME');
        $savedRuntime = getenv('XDG_RUNTIME_DIR');
        $blocked = sys_get_temp_dir() . '/sealcomms-blocked-' . bin2hex(random_bytes(6));
        mkdir($blocked, 0500);
        putenv('XDG_RUNTIME_DIR');
        putenv('HOME=' . $blocked);
        try {
            // No home or runtime directory, and no transport key for the HMAC-named temporary directory.
            $h = new Harness();
            $config = \Sealcomms\Config\Config::fromArray(['environment' => 'local']);
            $listener = new \Sealcomms\Tests\Support\RecordingListener();
            new \Sealcomms\Server\SealcommsServer($config, $h->store, $h->sessions, new \Sealcomms\Incident\ListenerDispatcher($listener));
            self::assertContains('incident_state_unavailable', $listener->types());
            self::assertSame('medium', $listener->events[0]->severity->value);
        } finally {
            putenv($savedHome === false ? 'HOME' : 'HOME=' . $savedHome);
            if ($savedRuntime !== false) {
                putenv('XDG_RUNTIME_DIR=' . $savedRuntime);
            }
            chmod($blocked, 0700);
            rmdir($blocked);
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
