<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Psr\EventDispatcher\EventDispatcherInterface;
use Sealcomms\Incident\IncidentEmitter;
use Sealcomms\Incident\IncidentEvent;
use Sealcomms\Incident\IncidentState;
use Sealcomms\Incident\IncidentType;
use Sealcomms\Tests\Support\Harness;

final class IncidentEndpointsTest extends TestCase
{
    public function testPreloginReports(): void
    {
        $h = new Harness(['prelogin_reports_per_minute' => 2]);
        $post = fn (string $body, array $server = []) => $h->send($h->request('POST', '/sealcomms/client-incidents', ['content-type' => 'application/json'], $body, $server));
        $ok = $post('{"code":"handshake_signature","path":"/login"}');
        self::assertSame(202, $ok->getStatusCode());
        self::assertSame('{}', (string) $ok->getBody());
        $event = $h->listener->last();
        self::assertSame('handshake_signature', $event->type->value);
        self::assertFalse($event->verified);
        self::assertSame('203.0.113.0', $event->context['ip']);
        self::assertSame('/login', $event->context['path']);

        self::assertSame(422, $post('{"code":"other"}')->getStatusCode());
        self::assertSame(429, $post('{"code":"downgrade_attempt"}')->getStatusCode());
        self::assertCount(1, $h->listener->events, 'nothing recorded beyond the limit or for invalid input');

        $v6 = $post('{"code":"downgrade_attempt","path":"bad path?q"}', ['REMOTE_ADDR' => '2001:db8:85a3::8a2e:370:7334']);
        self::assertSame(422, $v6->getStatusCode());
        $v6 = $post('{"code":"downgrade_attempt"}', ['REMOTE_ADDR' => '2001:db8:85a3::8a2e:370:7334']);
        self::assertSame(202, $v6->getStatusCode());
        self::assertSame('2001:db8:85a3::', $h->listener->last()->context['ip']);
    }

    public function testSessionReportsAreSealed(): void
    {
        $h = new Harness(['session_reports_per_minute' => 2]);
        $binding = $h->login('tok')['binding'];
        $ok = $h->sealed('tok', $binding, 'POST', '/sealcomms/incidents', ['code' => 'rid_mismatch', 'path' => '/api/v1/notes?secret=1']);
        self::assertSame(200, $ok['response']->getStatusCode());
        self::assertNull($h->open($binding, $ok['sealed'], $ok['response'])->data());
        $event = $h->listener->last();
        self::assertSame('client_response_invalid', $event->type->value);
        self::assertSame('rid_mismatch', $event->context['reported_code']);
        self::assertSame('/api/v1/notes', $event->context['path']);
        self::assertSame('tok', $event->context['session_id']);

        $invalid = $h->sealed('tok', $binding, 'POST', '/sealcomms/incidents', ['code' => 'nope']);
        self::assertSame(200, $invalid['response']->getStatusCode());
        self::assertSame(422, $h->open($binding, $invalid['sealed'], $invalid['response'])->status());
        $limited = $h->sealed('tok', $binding, 'POST', '/sealcomms/incidents', ['code' => 'file_invalid']);
        self::assertSame(429, $h->open($binding, $limited['sealed'], $limited['response'])->status());
        self::assertSame(['error' => 'rate_limited'], $h->open($binding, $limited['sealed'], $limited['response'])->data());
        self::assertSame(1, $h->handler->calls, 'the host never sees incident reports');
    }

    public function testEventsNeverCarrySecretsOrQueries(): void
    {
        $event = new IncidentEvent(IncidentType::Replayed, null, true, 'replayed', 409, [
            'path' => '/api/v1/notes?token=abc', 'nonce' => 'xyz', 'payload' => 'P', 'ip' => '1.2.3.4',
        ]);
        self::assertSame(['ip' => '1.2.3.4', 'path' => '/api/v1/notes'], $event->context);
        self::assertSame('high', $event->toArray()['severity']);
        self::assertTrue(IncidentType::ReplayStoreUnavailable->isState());
        self::assertFalse(IncidentType::Replayed->isState());
    }

    public function testListenerFailuresAreSwallowed(): void
    {
        $dispatcher = new class implements EventDispatcherInterface {
            public function dispatch(object $event): object
            {
                throw new \RuntimeException('listener down');
            }
        };
        $emitter = new IncidentEmitter($dispatcher);
        $emitter->emit(new IncidentEvent(IncidentType::Misconfigured, IncidentState::Raise));
        self::assertTrue($emitter->isOpen(IncidentType::Misconfigured));
    }
}
