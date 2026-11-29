<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

/**
 * Incident catalog of SPEC 12.2.
 */
enum IncidentType: string
{
    case ProductionDisableAttempt = 'production_disable_attempt';
    case Misconfigured = 'misconfigured';
    case ReplayStoreUnavailable = 'replay_store_unavailable';
    case RouteSignatureInvalid = 'route_signature_invalid';
    case RouteSignatureMissing = 'route_signature_missing';
    case RouteNotAllowed = 'route_not_allowed';
    case BffClientMismatch = 'bff_client_mismatch';
    case Replayed = 'replayed';
    case HandshakeInvalid = 'handshake_invalid';
    case HandshakeRateLimited = 'handshake_rate_limited';
    case UnsupportedResponse = 'unsupported_response';
    case ClientResponseInvalid = 'client_response_invalid';
    case HandshakeSignature = 'handshake_signature';
    case DetailsSignature = 'details_signature';
    case DowngradeAttempt = 'downgrade_attempt';
    case DecryptFailed = 'decrypt_failed';
    case RouteMismatch = 'route_mismatch';
    case FileInvalid = 'file_invalid';
    case PlainRequest = 'plain_request';
    case WindowExpired = 'window_expired';
    case MissingKey = 'missing_key';
    case SegmentOutOfRange = 'segment_out_of_range';
    /** Not in SPEC 12.2 (see SPEC-FEEDBACK): no private incident state directory, state incidents are per process. */
    case IncidentStateUnavailable = 'incident_state_unavailable';

    public function severity(): Severity
    {
        return match ($this) {
            self::ProductionDisableAttempt, self::Misconfigured, self::ReplayStoreUnavailable => Severity::Critical,
            self::DecryptFailed, self::RouteMismatch, self::FileInvalid, self::PlainRequest, self::IncidentStateUnavailable => Severity::Medium,
            self::WindowExpired, self::MissingKey, self::SegmentOutOfRange => Severity::Low,
            default => Severity::High,
        };
    }

    public function isState(): bool
    {
        return $this === self::Misconfigured || $this === self::ReplayStoreUnavailable;
    }
}
