<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Store\InMemoryNonceStore;
use Sealcomms\Store\NonceStore;
use Sealcomms\Store\RedisNonceStore;
use Sealcomms\Tests\Support\FakePredis;
use Sealcomms\Tests\Support\Keys;

final class ConfigTest extends TestCase
{
    /**
     * @param array<string, mixed> $values
     */
    private static function config(array $values = [], bool $production = false): Config
    {
        return Config::fromArray($values + [
            'transport_key' => Keys::transport(),
            'signing_key' => Keys::signingCurrent(),
            'require_shared_store' => 'false',
        ], $production);
    }

    private static function shared(): NonceStore
    {
        return new RedisNonceStore(new FakePredis());
    }

    public function testDefaults(): void
    {
        $c = Config::fromEnv([], false);
        self::assertTrue($c->enabled);
        self::assertSame('redis', $c->nonceStoreName);
        self::assertTrue($c->requireSharedStore);
        self::assertSame([120, 5, 240, 4, 2, 5, 6, 10, 10000], [$c->handshakeTtl, $c->handshakePerMinute, $c->replayTtl, $c->segmentMib, $c->parallelSegments, $c->preloginReportsPerMinute, $c->sessionReportsPerMinute, $c->skewProbeMinutes, $c->handshakeMaxOutstanding]);
        self::assertFalse($c->requireRouteSignature);
        self::assertSame(Config::DEFAULT_ENDPOINTS, $c->endpoints);
        self::assertSame(Config::DEFAULT_PASSWORD_FIELDS, $c->passwordFields);
        self::assertSame(4194304, $c->segmentSize());
        self::assertSame(TransportState::Misconfigured, $c->state(self::shared()), 'no transport key');
        self::assertContains('SEALCOMMS_TRANSPORT_KEY is missing', $c->problems(self::shared()));
    }

    public static function enabledValues(): iterable
    {
        yield 'absent' => [null, true];
        yield 'empty' => ['', true];
        yield 'garbage' => ['maybe', true];
        yield 'true' => ['true', true];
        yield 'false' => ['false', false];
        yield 'FALSE padded' => ['  FALSE ', false];
        yield '0' => ['0', false];
        yield 'off' => ['off', false];
        yield 'no' => ['No', false];
        yield 'bool false' => [false, false];
        yield 'int 0 is not explicit' => [0, true];
    }

    #[DataProvider('enabledValues')]
    public function testDefaultOnFlag(mixed $value, bool $enabled): void
    {
        $values = $value === null ? [] : ['enabled' => $value];
        self::assertSame($enabled, self::config($values)->enabled);
        $production = self::config($values, true);
        self::assertTrue($production->enabled, 'production always stays ON');
        self::assertSame(!$enabled, $production->productionDisableAttempt);
    }

    public function testPlainStateIgnoresProblems(): void
    {
        $c = Config::fromArray(['enabled' => 'off'], false);
        self::assertSame(TransportState::Plain, $c->state(null));
    }

    public function testSecureState(): void
    {
        $c = self::config();
        self::assertSame(TransportState::Secure, $c->state(new InMemoryNonceStore()));
        self::assertSame(TransportState::Misconfigured, $c->state(null));
    }

    public function testSharedStoreIsAlwaysRequiredInProduction(): void
    {
        self::assertSame(TransportState::Misconfigured, self::config([], true)->state(new InMemoryNonceStore()));
        self::assertSame(TransportState::Secure, self::config([], true)->state(self::shared()));
        self::assertSame(TransportState::Misconfigured, self::config(['require_shared_store' => 'yes'])->state(new InMemoryNonceStore()));
        self::assertSame(TransportState::Misconfigured, self::config(['require_shared_store' => 'unparseable'])->state(new InMemoryNonceStore()));
    }

    public static function keyProblems(): iterable
    {
        $tampered = base64_decode(Keys::signingCurrent());
        $tampered[63] = chr(ord($tampered[63]) ^ 1);
        yield 'transport not base64' => [['transport_key' => '***'], false];
        yield 'transport 31 bytes' => [['transport_key' => base64_encode(random_bytes(31))], false];
        yield 'transport non canonical' => [['transport_key' => rtrim(Keys::transport(), '=')], false];
        yield 'signing inconsistent' => [['signing_key' => base64_encode($tampered)], false];
        yield 'signing 32 bytes' => [['signing_key' => base64_encode(random_bytes(32))], false];
        yield 'signing missing in production' => [['signing_key' => ''], true];
        yield 'next invalid' => [['signing_next_key' => 'abc'], false];
        yield 'next equals current' => [['signing_next_key' => Keys::signingCurrent()], false];
        yield 'previous invalid' => [['signing_previous_public_key' => base64_encode(random_bytes(31))], false];
        yield 'previous equals current' => [['signing_previous_public_key' => Keys::signingCurrentPublic()], false];
    }

    /**
     * @param array<string, mixed> $values
     */
    #[DataProvider('keyProblems')]
    public function testKeyValidation(array $values, bool $production): void
    {
        self::assertSame(TransportState::Misconfigured, self::config($values, $production)->state(self::shared()));
    }

    public function testSigningKeyOptionalOutsideProduction(): void
    {
        $c = self::config(['signing_key' => '']);
        self::assertSame(TransportState::Secure, $c->state(new InMemoryNonceStore()));
        self::assertNull($c->signingKey());
        self::assertSame(TransportState::Secure, self::config(['signing_next_key' => Keys::signingNext(), 'signing_previous_public_key' => Keys::byName('signing_rogue_not_pinned')['public_key_b64']])->state(new InMemoryNonceStore()));
    }

    public static function bffProblems(): iterable
    {
        $secret = str_repeat('a', 32);
        yield 'bad id' => [['Web' => $secret]];
        yield 'id too long' => [[str_repeat('a', 33) => $secret]];
        yield 'leading dash' => [['-web' => $secret]];
        yield 'short secret' => [['web' => str_repeat('a', 31)]];
        yield 'missing secret' => [['web' => null]];
        yield 'same secrets' => [['web' => $secret, 'admin' => $secret]];
    }

    /**
     * @param array<string, mixed> $clients
     */
    #[DataProvider('bffProblems')]
    public function testBffClientValidation(array $clients): void
    {
        self::assertSame(TransportState::Misconfigured, self::config(['bff_clients' => $clients])->state(new InMemoryNonceStore()));
    }

    public function testBffClientsFromEnv(): void
    {
        $env = [
            'SEALCOMMS_TRANSPORT_KEY' => Keys::transport(),
            'SEALCOMMS_SIGNING_KEY' => Keys::signingCurrent(),
            'SEALCOMMS_REQUIRE_SHARED_STORE' => 'false',
            'SEALCOMMS_BFF_CLIENTS' => 'web, admin-panel',
            'SEALCOMMS_BFF_SECRET_WEB' => str_repeat('w', 32),
            'SEALCOMMS_BFF_SECRET_ADMIN_PANEL' => str_repeat('p', 40),
            'SEALCOMMS_REQUIRE_ROUTE_SIGNATURE' => 'true',
        ];
        $c = Config::fromEnv($env, false);
        self::assertSame(['web', 'admin-panel'], $c->bffClientIds);
        self::assertSame(['web' => str_repeat('w', 32), 'admin-panel' => str_repeat('p', 40)], $c->bffSecrets);
        self::assertTrue($c->requireRouteSignature);
        self::assertSame(TransportState::Secure, $c->state(new InMemoryNonceStore()));

        unset($env['SEALCOMMS_BFF_SECRET_ADMIN_PANEL']);
        self::assertSame(TransportState::Misconfigured, Config::fromEnv($env, false)->state(new InMemoryNonceStore()));
        $env['SEALCOMMS_BFF_CLIENTS'] = 'web,,admin';
        self::assertSame(TransportState::Misconfigured, Config::fromEnv($env, false)->state(new InMemoryNonceStore()));
    }

    public function testRouteSignatureBooleanParsing(): void
    {
        foreach (['', 'garbage', 'false', '0', null] as $value) {
            self::assertFalse(self::config(['require_route_signature' => $value])->requireRouteSignature);
        }
        foreach (['true', 'TRUE', '1', 'on', 'yes', true] as $value) {
            self::assertTrue(self::config(['require_route_signature' => $value, 'bff_clients' => ['web' => str_repeat('w', 32)]])->requireRouteSignature);
        }
        self::assertSame(TransportState::Misconfigured, self::config(['require_route_signature' => 'true'])->state(new InMemoryNonceStore()));
    }

    public static function numericRanges(): iterable
    {
        yield ['handshake_ttl', 30, true];
        yield ['handshake_ttl', 300, true];
        yield ['handshake_ttl', 29, false];
        yield ['handshake_ttl', 301, false];
        yield ['handshake_per_minute', 1, true];
        yield ['handshake_per_minute', 0, false];
        yield ['replay_ttl', 240, true];
        yield ['replay_ttl', 239, false];
        yield ['handshake_max_outstanding', 100, true];
        yield ['handshake_max_outstanding', 99, false];
        yield ['replay_ttl', 86400, true];
        yield ['segment_mib', 1, true];
        yield ['segment_mib', 16, true];
        yield ['segment_mib', 17, false];
        yield ['segment_mib', 0, false];
        yield ['parallel_segments', 8, true];
        yield ['parallel_segments', 9, false];
        yield ['prelogin_reports_per_minute', 0, false];
        yield ['session_reports_per_minute', 0, false];
        yield ['skew_probe_minutes', 0, true];
        yield ['skew_probe_minutes', 60, true];
        yield ['skew_probe_minutes', 61, false];
        yield ['skew_probe_minutes', -1, false];
        yield ['handshake_ttl', '120', true];
        yield ['handshake_ttl', ' 90 ', true];
        yield ['handshake_ttl', '1.5', false];
        yield ['handshake_ttl', 'abc', false];
        yield ['handshake_ttl', 90.0, false];
    }

    #[DataProvider('numericRanges')]
    public function testNumericRanges(string $name, mixed $value, bool $valid): void
    {
        $state = self::config([$name => $value])->state(new InMemoryNonceStore());
        self::assertSame($valid ? TransportState::Secure : TransportState::Misconfigured, $state);
    }

    public function testNumericFromEnv(): void
    {
        $c = Config::fromEnv([
            'SEALCOMMS_TRANSPORT_KEY' => Keys::transport(),
            'SEALCOMMS_HANDSHAKE_TTL' => '60',
            'SEALCOMMS_SEGMENT_MIB' => '8',
            'SEALCOMMS_SKEW_PROBE_MINUTES' => '0',
            'SEALCOMMS_REPLAY_TTL' => '',
        ], false);
        self::assertSame([60, 8, 0, 240], [$c->handshakeTtl, $c->segmentMib, $c->skewProbeMinutes, $c->replayTtl]);
    }

    public function testRoutesEndpointsAndProxies(): void
    {
        $c = self::config([
            'endpoints' => ['details' => '/secure/details/'],
            'handshake_routes' => '/login, /password/*',
            'excluded_routes' => ['callbacks.*'],
            'trusted_proxies' => '10.0.0.0/8, nonsense',
            'password_fields' => ['pin'],
        ]);
        self::assertSame('/secure/details', $c->endpoints['details']);
        self::assertTrue($c->handshakeRoutes->matches('/password/reset'));
        self::assertTrue($c->handshakeRoutes->matches('/login/'));
        self::assertFalse($c->handshakeRoutes->matches('/logout'));
        self::assertTrue($c->excludedRoutes->matches('/x', 'callbacks.stripe'));
        self::assertTrue($c->trustedProxies->isTrusted('10.2.3.4'));
        self::assertSame(['pin'], $c->passwordFields);
        self::assertSame(['SEALCOMMS_TRUSTED_PROXIES entry ignored (not an IP or CIDR): nonsense'], $c->warnings());
        self::assertSame(TransportState::Secure, $c->state(new InMemoryNonceStore()));

        self::assertSame(TransportState::Misconfigured, self::config(['endpoints' => ['details' => 'relative']])->state(new InMemoryNonceStore()));
        self::assertSame(TransportState::Misconfigured, self::config(['endpoints' => ['details' => '/sealcomms/handshake']])->state(new InMemoryNonceStore()));
        self::assertSame(TransportState::Misconfigured, self::config(['endpoints' => ['unknown' => '/x']])->state(new InMemoryNonceStore()));
        self::assertContains('SEALCOMMS_TRUSTED_PROXIES is empty: forwarding headers are not trusted from any peer', self::config()->warnings());
    }

    public function testProblemsNeverContainSecrets(): void
    {
        $secret = str_repeat('s', 20);
        $c = self::config(['bff_clients' => ['web' => $secret], 'transport_key' => 'c2VjcmV0']);
        foreach ($c->problems(null) as $problem) {
            self::assertStringNotContainsString($secret, $problem);
            self::assertStringNotContainsString('c2VjcmV0', $problem);
        }
        self::assertStringNotContainsString(Keys::transport(), print_r(self::config(), true));
    }
}
