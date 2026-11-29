<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Incident\IncidentEmitter;
use Sealcomms\Incident\IncidentType;
use Sealcomms\Store\NonceStore;
use Sealcomms\Store\NonceStoreException;

/**
 * Single-use nonce registration per session scope (SPEC 7.4).
 */
final class ReplayGuard
{
    public function __construct(
        private readonly NonceStore $store,
        private readonly int $ttl,
        private readonly ?IncidentEmitter $incidents = null,
    ) {
    }

    public static function key(string $scope, string $minute, string $nonce): string
    {
        return 'sealcomms:nonce:' . $scope . ':' . $minute . ':' . bin2hex($nonce);
    }

    /**
     * @throws SealcommsException replay_store_unavailable | replayed
     */
    public function register(string $scope, string $minute, string $nonce): void
    {
        try {
            $added = $this->store->add(self::key($scope, $minute, $nonce), $this->ttl);
        } catch (NonceStoreException $e) {
            throw SealcommsException::of(ErrorCode::ReplayStoreUnavailable, null, $e);
        }
        if (!$added) {
            throw SealcommsException::of(ErrorCode::Replayed);
        }
        $this->incidents?->clear(IncidentType::ReplayStoreUnavailable);
    }
}
