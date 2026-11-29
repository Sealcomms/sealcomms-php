<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

/**
 * Incident event of SPEC 12.1, dispatched through PSR-14.
 *
 * The context never contains keys, tokens, nonces, payloads, decrypted bodies,
 * file contents, query strings or handshake ids.
 */
final class IncidentEvent
{
    public const CONTEXT_KEYS = ['ip', 'method', 'path', 'route', 'session_id', 'user_id', 'minute', 'reason', 'reported_code'];

    public readonly Severity $severity;

    /** @var array<string, string|null> */
    public readonly array $context;

    /**
     * @param array<string, mixed> $context
     */
    public function __construct(
        public readonly IncidentType $type,
        public readonly ?IncidentState $state = null,
        public readonly bool $verified = true,
        public readonly ?string $code = null,
        public readonly ?int $httpStatus = null,
        array $context = [],
    ) {
        $this->severity = $type->severity();
        $clean = [];
        foreach (self::CONTEXT_KEYS as $key) {
            if (!array_key_exists($key, $context)) {
                continue;
            }
            $value = $context[$key];
            if ($key === 'path' && is_string($value)) {
                $value = explode('?', $value, 2)[0];
            }
            $clean[$key] = $value === null ? null : (is_scalar($value) ? (string) $value : null);
        }
        $this->context = $clean;
    }

    /**
     * @return array{type: string, severity: string, state: string|null, verified: bool, code: string|null, http_status: int|null, context: array<string, string|null>}
     */
    public function toArray(): array
    {
        return [
            'type' => $this->type->value,
            'severity' => $this->severity->value,
            'state' => $this->state?->value,
            'verified' => $this->verified,
            'code' => $this->code,
            'http_status' => $this->httpStatus,
            'context' => $this->context,
        ];
    }
}
