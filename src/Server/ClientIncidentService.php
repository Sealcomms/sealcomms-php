<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Config\Config;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Incident\IncidentEmitter;
use Sealcomms\Incident\IncidentEvent;
use Sealcomms\Incident\IncidentType;
use Sealcomms\Net\TrustedProxies;
use Sealcomms\RateLimit\RateLimiter;
use Sealcomms\Store\NonceStoreException;

/**
 * Client-reported incidents: pre-login reports (SPEC 5.3) and session reports (SPEC 5.4).
 */
final class ClientIncidentService
{
    public const PRELOGIN_CODES = ['handshake_signature', 'details_signature', 'downgrade_attempt'];
    public const SESSION_CODES = ['response_invalid', 'rid_mismatch', 'response_window', 'file_invalid'];

    public function __construct(
        private readonly Config $config,
        private readonly RateLimiter $rateLimiter,
        private readonly IncidentEmitter $incidents,
    ) {
    }

    /**
     * Pre-login report: 202 {} on success, 422 on invalid input, 429 beyond the rate limit (nothing recorded).
     * Every attempt counts toward the limit, valid or not.
     *
     * @throws SealcommsException replay_store_unavailable when the limiter's store fails
     */
    public function prelogin(mixed $body, ?string $clientIp): PlainResponse
    {
        if (!$this->allow('sealcomms:prelogin-report:' . TrustedProxies::rateKey($clientIp), $this->config->preloginReportsPerMinute)) {
            return PlainResponse::json(429, ['error' => 'rate_limited']);
        }
        $code = is_array($body) ? ($body['code'] ?? null) : null;
        $path = is_array($body) ? ($body['path'] ?? null) : null;
        if (!is_string($code) || !in_array($code, self::PRELOGIN_CODES, true)
            || ($path !== null && (!is_string($path) || preg_match('/^\/?[A-Za-z0-9._\/-]{1,255}$/', $path) !== 1))) {
            return PlainResponse::json(422, ['error' => 'invalid_report']);
        }
        $this->incidents->emit(new IncidentEvent(
            IncidentType::from($code),
            null,
            false,
            $code,
            null,
            ['ip' => TrustedProxies::truncate($clientIp), 'path' => $path, 'reason' => 'client report'],
        ));

        return PlainResponse::json(202, '{}');
    }

    /**
     * Session report (sealed route): returns [status, data] for the sealed response.
     *
     * @return array{0: int, 1: mixed}
     *
     * @throws SealcommsException replay_store_unavailable when the limiter's store fails
     */
    public function session(mixed $data, string $sessionId, IncidentContext $context): array
    {
        if (!$this->allow('sealcomms:session-report:' . $sessionId, $this->config->sessionReportsPerMinute)) {
            return [429, ['error' => 'rate_limited']];
        }
        $code = is_array($data) ? ($data['code'] ?? null) : null;
        $path = is_array($data) ? ($data['path'] ?? null) : null;
        if (!is_string($code) || !in_array($code, self::SESSION_CODES, true)
            || ($path !== null && (!is_string($path) || preg_match('/^.{0,255}$/su', $path) !== 1))) {
            return [422, ['error' => 'invalid_report']];
        }
        $reported = $path === null ? null : explode('?', $path, 2)[0];
        $this->incidents->emit(new IncidentEvent(
            IncidentType::ClientResponseInvalid,
            null,
            true,
            $code,
            null,
            ['path' => $reported, 'reported_code' => $code, 'reason' => 'client report'] + $context->toArray(),
        ));

        return [200, null];
    }

    private function allow(string $key, int $limit): bool
    {
        try {
            return $this->rateLimiter->attempt($key, $limit, 60);
        } catch (NonceStoreException $e) {
            throw SealcommsException::of(ErrorCode::ReplayStoreUnavailable, null, $e);
        }
    }
}
