<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Encoding\StrictJson;
use Sealcomms\Route\QueryNormalizer;

/**
 * How a client sends a request body (SPEC 8.5, decision 68): form-encoded and JSON bodies become envelope "data",
 * an untyped body must be strict JSON, and only explicit non-JSON, non-form types go as raw sealed bodies.
 * Nothing is silently retyped: anything else is refused.
 */
final class BodyCarrier
{
    public const DATA = 'data';
    public const RAW = 'raw';
    public const REFUSE = 'refuse';

    /**
     * @return array{carrier: string, data?: mixed, type?: string}
     */
    public static function decide(?string $contentType, string $body): array
    {
        $media = $contentType === null ? null : strtolower(trim(explode(';', $contentType, 2)[0]));
        if ($media === 'application/x-www-form-urlencoded') {
            $data = self::parseForm($body);

            return $data === null ? ['carrier' => self::REFUSE] : ['carrier' => self::DATA, 'data' => $data];
        }
        if ($media === null || $media === '' || $media === 'application/json' || str_ends_with($media, '+json')) {
            [$ok, $data] = StrictJson::decode($body);

            return $ok ? ['carrier' => self::DATA, 'data' => $data] : ['carrier' => self::REFUSE];
        }

        return ['carrier' => self::RAW, 'type' => (string) $contentType];
    }

    /**
     * Parses a form-encoded body with the bracket grammar of SPEC 7.3 ("a[b][]"); null when a name breaks it.
     *
     * @return array<array-key, mixed>|null
     */
    public static function parseForm(string $body): ?array
    {
        if (!QueryNormalizer::namesValid($body)) {
            return null;
        }
        $out = [];
        foreach (explode('&', $body) as $part) {
            if ($part === '') {
                continue;
            }
            $split = explode('=', $part, 2);
            $name = self::decode($split[0]);
            $value = self::decode($split[1] ?? '');
            preg_match_all('/\[([^\]]*)\]/', $name, $m);
            $keys = array_merge([explode('[', $name, 2)[0]], $m[1]);
            $node = &$out;
            $last = count($keys) - 1;
            foreach ($keys as $i => $key) {
                if (!is_array($node)) {
                    $node = [];
                }
                if ($key === '') {
                    $node[] = $i === $last ? $value : [];
                    $key = array_key_last($node);
                } elseif ($i === $last) {
                    $node[$key] = $value;
                } elseif (!isset($node[$key]) || !is_array($node[$key])) {
                    $node[$key] = [];
                }
                $node = &$node[$key];
            }
            unset($node);
        }

        return $out;
    }

    private static function decode(string $value): string
    {
        return (string) preg_replace_callback('/%([0-9A-Fa-f]{2})/', static fn (array $m): string => chr((int) hexdec($m[1])), str_replace('+', ' ', $value));
    }
}
