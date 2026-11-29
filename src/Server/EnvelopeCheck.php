<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Envelope\BodyDescriptor;
use Sealcomms\Envelope\FileManifestEntry;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;

/**
 * Consistency of the envelope file fields with the carrier and the file parts (SPEC 7.2.1, 9.3).
 */
final class EnvelopeCheck
{
    public const MULTIPART = 'multipart';
    public const JSON_BODY = 'json_body';
    public const PROOF = 'proof';
    public const PROOF_WITH_BODY = 'proof_with_body';

    /**
     * @param array<array-key, mixed> $envelope
     * @param list<string> $parts names of the file parts of the request
     *
     * @throws SealcommsException file_manifest | plain_body
     */
    public static function check(string $carrier, array $envelope, array $parts): void
    {
        if (array_key_exists('files', $envelope) && $carrier !== self::MULTIPART) {
            throw SealcommsException::of(ErrorCode::FileManifest, 'manifest outside multipart');
        }
        if ($carrier === self::MULTIPART) {
            $files = $envelope['files'] ?? [];
            if (!is_array($files) || ($files !== [] && array_is_list($files))) {
                throw SealcommsException::of(ErrorCode::FileManifest, 'manifest');
            }
            $names = array_map('strval', array_keys($files));
            $parts = array_map('strval', $parts);
            sort($names);
            sort($parts);
            if ($names !== $parts) {
                throw SealcommsException::of(ErrorCode::FileManifest, 'parts differ from manifest');
            }
            foreach ($files as $entry) {
                $parsed = FileManifestEntry::fromArray($entry);
                if ($parsed === null || UploadDecryptor::fieldPath($parsed->field) === null) {
                    throw SealcommsException::of(ErrorCode::FileManifest, 'entry');
                }
            }
        }
        if ($carrier === self::PROOF_WITH_BODY && !array_key_exists('body', $envelope)) {
            throw SealcommsException::of(ErrorCode::PlainBody, 'body without descriptor');
        }
        if (array_key_exists('body', $envelope)) {
            if ($carrier !== self::PROOF_WITH_BODY) {
                throw SealcommsException::of(ErrorCode::FileManifest, 'body descriptor without raw body');
            }
            if (BodyDescriptor::fromArray($envelope['body']) === null) {
                throw SealcommsException::of(ErrorCode::FileManifest, 'body descriptor');
            }
        }
    }
}
