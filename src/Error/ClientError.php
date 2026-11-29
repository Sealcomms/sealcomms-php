<?php

declare(strict_types=1);

namespace Sealcomms\Error;

/**
 * Client-side codes of SPEC 11.2 (never sent by the server).
 */
enum ClientError: string
{
    case ResponseInvalid = 'response_invalid';
    case RidMismatch = 'rid_mismatch';
    case ResponseWindow = 'response_window';
    case FileInvalid = 'file_invalid';
    case HandshakeSignature = 'handshake_signature';
    case DetailsSignature = 'details_signature';
    case DowngradeAttempt = 'downgrade_attempt';
    case Unavailable = 'unavailable';
}
