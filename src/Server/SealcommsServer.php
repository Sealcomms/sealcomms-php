<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Incident\IncidentEmitter;
use Sealcomms\Incident\IncidentEvent;
use Sealcomms\Incident\IncidentType;
use Sealcomms\RateLimit\InMemoryRateLimiter;
use Sealcomms\RateLimit\NonceStoreRateLimiter;
use Sealcomms\RateLimit\RateLimiter;
use Sealcomms\Session\SessionBinding;
use Sealcomms\Store\NonceStore;
use Sealcomms\Time\SystemClock;

/**
 * Composition root of the server side: configuration, host hooks and the core services.
 */
final class SealcommsServer
{
    private static bool $disableAttemptReported = false;

    public readonly ClockInterface $clock;
    public readonly IncidentEmitter $incidents;
    public readonly RateLimiter $rateLimiter;
    public readonly InputNormalizer $normalizer;
    public readonly FileResponseInspector $inspector;
    public readonly ErrorResponder $errors;
    public readonly DetailsService $details;
    public readonly HandshakeService $handshakes;
    public readonly ResponseSealer $sealer;
    public readonly ClientIncidentService $clientIncidents;
    public readonly ?ReplayGuard $replay;
    private ?TransportState $state = null;

    /**
     * @param RateLimiter|null $rateLimiter defaults to a limiter on the nonce store (shared when the store is)
     */
    public function __construct(
        public readonly Config $config,
        public readonly ?NonceStore $store,
        public readonly SessionBinding $sessions,
        ?EventDispatcherInterface $events = null,
        ?ClockInterface $clock = null,
        ?RateLimiter $rateLimiter = null,
        ?InputNormalizer $normalizer = null,
        ?FileResponseInspector $inspector = null,
        ?LoggerInterface $logger = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
        $this->incidents = new IncidentEmitter($events, $logger);
        $this->rateLimiter = $rateLimiter ?? ($store !== null ? new NonceStoreRateLimiter($store, $this->clock) : new InMemoryRateLimiter($this->clock));
        $this->normalizer = $normalizer ?? new DefaultInputNormalizer();
        $this->inspector = $inspector ?? new DefaultFileResponseInspector();
        $this->errors = new ErrorResponder($this->incidents, $this->clock);
        $this->details = new DetailsService($config, $store, $this->clock);
        $this->handshakes = new HandshakeService($config, $store, $this->rateLimiter, $this->clock);
        $this->sealer = new ResponseSealer($this->clock, $config->segmentSize());
        $this->clientIncidents = new ClientIncidentService($config, $this->rateLimiter, $this->incidents);
        $this->replay = $store !== null ? new ReplayGuard($store, $config->replayTtl, $this->incidents) : null;

        if ($config->productionDisableAttempt && !self::$disableAttemptReported) {
            self::$disableAttemptReported = true;
            $this->incidents->emit(new IncidentEvent(IncidentType::ProductionDisableAttempt, null, true, null, null, ['reason' => 'SEALCOMMS_ENABLED is false in production']));
        }
    }

    public function state(): TransportState
    {
        return $this->state ??= $this->config->state($this->store);
    }

    public function enabled(): bool
    {
        return $this->config->enabled;
    }

    public function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    /**
     * @internal resets the once-per-process guard (tests)
     */
    public static function resetProcessState(): void
    {
        self::$disableAttemptReported = false;
    }
}
