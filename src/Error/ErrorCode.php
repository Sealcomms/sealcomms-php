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
    case RouteNotAllowed = 'route_not_allowed';
    case RouteTooLong = 'route_too_long';
    case InvalidQuery = 'invalid_query';
    case ClientMismatch = 'client_mismatch';
    case UnsupportedMethod = 'unsupported_method';
    /** Not in SPEC 11.1 (see SPEC-FEEDBACK): an upload over the PHP or web server size limits. */
    case PayloadTooLarge = 'payload_too_large';
    /** Not in SPEC 11.1 (see SPEC-FEEDBACK): PHP could not receive an uploaded part (partial, no temp dir, ...). */
    case UploadFailed = 'upload_failed';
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
            self::RouteSignatureRequired, self::RouteNotAllowed, self::ClientMismatch => 403,
            self::UnsupportedMethod => 405,
            self::RouteTooLong => 414,
            self::PayloadTooLarge => 413,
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
            self::RouteMismatch, self::RouteTooLong, self::InvalidQuery => IncidentType::RouteMismatch,
            self::RouteSignature => IncidentType::RouteSignatureInvalid,
            self::RouteSignatureRequired => IncidentType::RouteSignatureMissing,
            self::RouteNotAllowed => IncidentType::RouteNotAllowed,
            self::ClientMismatch => IncidentType::BffClientMismatch,
            self::Replayed => IncidentType::Replayed,
            self::ReplayStoreUnavailable => IncidentType::ReplayStoreUnavailable,
            self::Misconfigured => IncidentType::Misconfigured,
            self::HandshakeExpired, self::HandshakeInvalid => IncidentType::HandshakeInvalid,
            self::MissingKey => IncidentType::MissingKey,
            self::FileManifest, self::FileInvalid => IncidentType::FileInvalid,
            self::SegmentOutOfRange => IncidentType::SegmentOutOfRange,
            self::UnsupportedResponse => IncidentType::UnsupportedResponse,
            self::RateLimited => IncidentType::HandshakeRateLimited,
            self::NotEnabled, self::UnsupportedMethod, self::PayloadTooLarge, self::UploadFailed => null,
        };
    }
}
