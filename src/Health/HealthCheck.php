<?php

declare(strict_types=1);

namespace Sealcomms\Health;

use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Store\NonceStore;
use Sealcomms\Store\NonceStoreException;

/**
 * Evaluates the configured check of SPEC 4.5 and reports the items a "check" command shows.
 * Never prints secret values, only key ids.
 */
final class HealthCheck
{
    public function __construct(private readonly Config $config, private readonly ?NonceStore $store, private readonly bool $probeStore = true)
    {
    }

    public function run(): HealthReport
    {
        $c = $this->config;
        $items = [];
        $items[] = new HealthItem('environment', HealthItem::INFO, ($c->production ? 'production' : 'not production') . ' (environment "' . ($c->environment ?? '') . '")');
        $items[] = new HealthItem('published_exclusions', HealthItem::INFO, $c->publishedExclusions->patterns === [] ? 'none' : implode(', ', $c->publishedExclusions->patterns));
        if ($c->productionDisableAttempt) {
            $items[] = new HealthItem('enabled', HealthItem::WARN, 'SEALCOMMS_ENABLED is false in production and is ignored (encryption stays ON)');
        } else {
            $items[] = new HealthItem('enabled', $c->enabled ? HealthItem::OK : HealthItem::WARN, $c->enabled ? 'encryption ON' : 'encryption OFF (plain state, development only)');
        }

        $items[] = $c->transportKey !== null
            ? new HealthItem('transport_key', HealthItem::OK, 'key id ' . $c->transportKey->keyId)
            : new HealthItem('transport_key', HealthItem::FAIL, 'missing or invalid');

        $set = $c->signingKeys;
        $items[] = $set->current !== null
            ? new HealthItem('signing_key', HealthItem::OK, 'current key id ' . $set->current->keyId())
            : new HealthItem('signing_key', $c->production ? HealthItem::FAIL : HealthItem::WARN, 'not configured: no statement and unsigned handshakes (clients must run in dev mode)');
        if ($set->next !== null) {
            $items[] = new HealthItem('signing_next_key', HealthItem::INFO, 'next key id ' . $set->next->keyId() . ' (published, never signs)');
        }
        if ($set->previous !== null) {
            $items[] = new HealthItem('signing_previous_public_key', HealthItem::INFO, 'previous key id ' . $set->previous->keyId . ' (published during rotation)');
        }

        $items[] = new HealthItem('bff_clients', HealthItem::INFO, $c->bffClientIds === [] ? 'none' : implode(', ', $c->bffClientIds));
        $items[] = new HealthItem('require_route_signature', HealthItem::INFO, $c->requireRouteSignature ? 'on (direct API access refused)' : 'off');

        $items[] = $this->storeItem();

        $items[] = new HealthItem('parameters', HealthItem::INFO, sprintf(
            'handshake_ttl=%d handshake_max_outstanding=%d handshake_per_minute=%d replay_ttl=%d segment_mib=%d parallel_segments=%d prelogin_reports_per_minute=%d session_reports_per_minute=%d skew_probe_minutes=%d',
            $c->handshakeTtl, $c->handshakeMaxOutstanding, $c->handshakePerMinute, $c->replayTtl, $c->segmentMib, $c->parallelSegments,
            $c->preloginReportsPerMinute, $c->sessionReportsPerMinute, $c->skewProbeMinutes,
        ));
        $items[] = new HealthItem('endpoints', HealthItem::INFO, implode(' ', array_map(
            static fn (string $k, string $v): string => $k . '=' . $v,
            array_keys($c->endpoints),
            $c->endpoints,
        )));

        foreach ($c->problems($this->store) as $problem) {
            $items[] = new HealthItem('problem', $c->enabled ? HealthItem::FAIL : HealthItem::WARN, $problem);
        }
        foreach ($c->warnings($this->store) as $warning) {
            $items[] = new HealthItem('warning', HealthItem::WARN, $warning);
        }

        $state = $c->state($this->store);
        $items[] = new HealthItem('state', $state === TransportState::Misconfigured ? HealthItem::FAIL : HealthItem::OK, $state->value);

        return new HealthReport($state, $items);
    }

    private function storeItem(): HealthItem
    {
        $name = 'nonce_store';
        if ($this->store === null) {
            return new HealthItem($name, HealthItem::FAIL, $this->config->nonceStoreName . ': not available');
        }
        $shared = $this->store->isShared() ? 'shared' : 'not shared';
        if ($this->probeStore) {
            try {
                $this->store->add('sealcomms:health:' . bin2hex(random_bytes(8)), 5);
            } catch (NonceStoreException) {
                return new HealthItem($name, HealthItem::FAIL, $this->config->nonceStoreName . ' (' . $shared . '): unreachable');
            }
        }
        $required = $this->config->requireSharedStore;
        try {
            $policy = $this->store->evictionPolicy() ?? 'unknown (CONFIG GET refused)';
        } catch (NonceStoreException) {
            $policy = 'unreadable';
        }
        $dedicated = in_array($this->store->identity(), $this->config->hostStoreIdentities, true) ? 'NOT dedicated' : 'dedicated';

        return new HealthItem(
            $name,
            $required && !$this->store->isShared() ? HealthItem::FAIL : HealthItem::OK,
            $this->config->nonceStoreName . ' (' . $shared . ($required ? ', shared storage required' : '') . ', ' . $dedicated
                . ', eviction policy ' . $policy . ')' . ($this->probeStore ? ', reachable' : ''),
        );
    }
}
