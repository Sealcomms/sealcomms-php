<?php

declare(strict_types=1);

namespace Sealcomms\Error;

use Sealcomms\Incident\IncidentType;

/**
 * Server error codes of SPEC 11.1 with their HTTP status and incident type.
 */
enum ErrorCode: string
{
    case PlainBody = 'plain_body';
    case MissingProof = 'missing_proof';
    case InvalidPayload = 'invalid_payload';
    case WindowExpired = 'window_expired';
    case RouteMismatch = 'route_mismatch';
    case RouteSignature = 'route_signature';
    case RouteSignatureRequired = 'route_signature_required';
    case Replayed = 'replayed';
    case ReplayStoreUnavailable = 'replay_store_unavailable';
    case Misconfigured = 'misconfigured';
    case HandshakeRequired = 'handshake_required';
    case HandshakeExpired = 'handshake_expired';
    case HandshakeInvalid = 'handshake_invalid';
    case MissingKey = 'missing_key';
    case FileManifest = 'file_manifest';
    case FileInvalid = 'file_invalid';
    case SegmentOutOfRange = 'segment_out_of_range';
    case UnsupportedResponse = 'unsupported_response';
    case RateLimited = 'rate_limited';
    case NotEnabled = 'not_enabled';

    public function httpStatus(): int
    {
        return match ($this) {
            self::RouteSignatureRequired => 403,
            self::Replayed => 409,
            self::ReplayStoreUnavailable, self::Misconfigured => 503,
            self::MissingKey => 401,
            self::UnsupportedResponse => 500,
            self::RateLimited => 429,
            self::NotEnabled => 404,
            default => 400,
        };
    }

    public function incidentType(): ?IncidentType
    {
        return match ($this) {
            self::PlainBody, self::MissingProof, self::HandshakeRequired => IncidentType::PlainRequest,
            self::InvalidPayload => IncidentType::DecryptFailed,
            self::WindowExpired => IncidentType::WindowExpired,
            self::RouteMismatch => IncidentType::RouteMismatch,
            self::RouteSignature => IncidentType::RouteSignatureInvalid,
            self::RouteSignatureRequired => IncidentType::RouteSignatureMissing,
            self::Replayed => IncidentType::Replayed,
            self::ReplayStoreUnavailable => IncidentType::ReplayStoreUnavailable,
            self::Misconfigured => IncidentType::Misconfigured,
            self::HandshakeExpired, self::HandshakeInvalid => IncidentType::HandshakeInvalid,
            self::MissingKey => IncidentType::MissingKey,
            self::FileManifest, self::FileInvalid => IncidentType::FileInvalid,
            self::SegmentOutOfRange => IncidentType::SegmentOutOfRange,
            self::UnsupportedResponse => IncidentType::UnsupportedResponse,
            self::RateLimited => IncidentType::HandshakeRateLimited,
            self::NotEnabled => null,
        };
    }
}
