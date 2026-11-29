<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Crypto\Signatures;
use Sealcomms\Encoding\Base64;
use Sealcomms\Keys\KeyId;
use Sealcomms\Protocol;
use Sealcomms\Time\TimeFormat;

/**
 * Details decision of a client (SPEC 8.2), for PHP clients and server-to-server callers (8.10).
 */
final class DetailsDecider
{
    private const STATES = ['secure', 'plain', 'misconfigured'];
    private const FIELDS = ['state', 'key_id', 'public_key', 'signed_at', 'audience', 'params', 'exclusions', 'signing_key_id', 'signature'];

    /**
     * @param mixed $response decoded details answer
     * @param list<string>|string $pinnedKeys
     * @param int $now the local, uncorrected clock
     * @param bool $dev client dev mode: unsigned answers are accepted only without pins and with dev
     */
    public static function decide(mixed $response, array|string $pinnedKeys, string $audience, int $now, bool $dev = false): DetailsDecision
    {
        $unavailable = new DetailsDecision(DetailsDecision::UNAVAILABLE, false);
        $d = is_array($response) ? ($response['sealcomms'] ?? null) : null;
        if (!is_array($d) || ($d['version'] ?? null) !== Protocol::VERSION || !in_array($d['state'] ?? null, self::STATES, true)) {
            return $unavailable;
        }
        $state = $d['state'];
        if ($state === 'secure' && (Base64::decodeLength($d['public_key'] ?? null, 32) === null
            || !is_string($d['key_id'] ?? null) || !is_string($d['signing_key_id'] ?? null)
            || Signatures::paramsString($d['params'] ?? null) === null || Signatures::exclusionsDigest($d['excluded_routes'] ?? null) === null)) {
            return $unavailable;
        }
        $outcome = $state === 'misconfigured' ? DetailsDecision::UNAVAILABLE : $state;
        $keyId = $state === 'secure' ? $d['key_id'] : null;
        $publicKey = $state === 'secure' ? $d['public_key'] : null;
        $excluded = $state === 'secure' ? $d['excluded_routes'] : null;
        $pinned = PinnedKeys::parse($pinnedKeys);
        if ($pinned === []) {
            return $dev ? new DetailsDecision($outcome, false, null, null, null, $keyId, $publicKey, $excluded) : $unavailable;
        }

        $statement = $d['statement'] ?? null;
        if ($statement === null) {
            return new DetailsDecision(DetailsDecision::UNAVAILABLE, false, incident: $state === 'plain' ? 'downgrade_attempt' : 'details_signature');
        }
        $refused = new DetailsDecision(DetailsDecision::UNAVAILABLE, false, incident: 'details_signature');
        if (!is_array($statement)) {
            return $refused;
        }
        foreach (self::FIELDS as $field) {
            if (!is_string($statement[$field] ?? null)) {
                return $refused;
            }
        }
        if ($statement['audience'] !== $audience || $statement['state'] !== $state) {
            return $refused;
        }
        $signedAt = TimeFormat::parse($statement['signed_at']);
        if ($signedAt === null || abs($now - $signedAt) > ($state === 'secure' ? 86400 : 300)) {
            return $refused;
        }
        $consistent = $state === 'secure'
            ? $statement['key_id'] === $d['key_id'] && $statement['public_key'] === $d['public_key']
                && $statement['params'] === Signatures::paramsString($d['params'])
                && $statement['exclusions'] === Signatures::exclusionsDigest($d['excluded_routes'])
            : $statement['key_id'] === '' && $statement['public_key'] === '' && $statement['params'] === '' && $statement['exclusions'] === '';
        if (!$consistent) {
            return $refused;
        }
        $message = Signatures::detailsMessage($state, $statement['key_id'], $statement['public_key'], $statement['signed_at'], $statement['audience'], $statement['params'], $statement['exclusions']);
        $signer = Signatures::findSigner($message, $statement['signature'], $pinned);
        if ($signer === null) {
            return $refused;
        }
        $signerId = KeyId::of($signer->publicKey);
        if ($statement['signing_key_id'] !== $signerId || ($state === 'secure' && $d['signing_key_id'] !== $signerId)) {
            return $refused;
        }

        return new DetailsDecision($outcome, true, $signerId, $signedAt, null, $keyId, $publicKey, $excluded);
    }
}
