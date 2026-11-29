<?php

declare(strict_types=1);

namespace Sealcomms\Net;

use Psr\Http\Message\ServerRequestInterface;

/**
 * Client IP and audience resolution honouring trusted proxies (SPEC 13.3).
 * Forwarding headers are read only when the immediate peer is trusted; an empty list trusts nobody.
 */
final class TrustedProxies
{
    /** @var list<IpRange> */
    private readonly array $ranges;

    /** @var list<string> */
    public readonly array $invalid;

    /**
     * @param list<string>|string $proxies list or comma-separated string of IPs/CIDRs
     */
    public function __construct(array|string $proxies = [])
    {
        if (is_string($proxies)) {
            $proxies = $proxies === '' ? [] : explode(',', $proxies);
        }
        $ranges = [];
        $invalid = [];
        foreach ($proxies as $entry) {
            $entry = trim((string) $entry);
            if ($entry === '') {
                continue;
            }
            $range = IpRange::parse($entry);
            if ($range === null) {
                $invalid[] = $entry;
            } else {
                $ranges[] = $range;
            }
        }
        $this->ranges = $ranges;
        $this->invalid = $invalid;
    }

    public function isEmpty(): bool
    {
        return $this->ranges === [];
    }

    public function isTrusted(?string $ip): bool
    {
        if ($ip === null || $ip === '') {
            return false;
        }
        foreach ($this->ranges as $range) {
            if ($range->contains($ip)) {
                return true;
            }
        }

        return false;
    }

    public static function peer(ServerRequestInterface $request): ?string
    {
        $peer = $request->getServerParams()['REMOTE_ADDR'] ?? null;

        return is_string($peer) && $peer !== '' ? $peer : null;
    }

    public function clientIp(ServerRequestInterface $request): ?string
    {
        $peer = self::peer($request);
        if ($peer === null) {
            return null;
        }
        $forwarded = $request->hasHeader('x-forwarded-for') ? $request->getHeaderLine('x-forwarded-for') : null;

        return $this->resolveClientIp($peer, $forwarded);
    }

    /**
     * Client IP of SPEC 13.3: the socket peer unless it is a trusted proxy; then x-forwarded-for walked
     * from the right, skipping trusted entries. An invalid entry stops the walk at the last valid address.
     */
    public function resolveClientIp(string $peer, ?string $forwardedFor): string
    {
        $peer = self::canonical($peer) ?? $peer;
        if ($forwardedFor === null || !$this->isTrusted($peer)) {
            return $peer;
        }
        $client = $peer;
        foreach (array_reverse(array_map('trim', explode(',', $forwardedFor))) as $entry) {
            $ip = self::canonical($entry);
            if ($ip === null) {
                return $client;
            }
            $client = $ip;
            if (!$this->isTrusted($ip)) {
                return $ip;
            }
        }

        return $client;
    }

    /**
     * Rate key of SPEC 13.3: the IPv4 address, or the IPv6 /64 prefix ("2001:db8:1:2::/64").
     */
    public static function rateKey(?string $ip): string
    {
        $packed = $ip === null ? null : IpRange::pack($ip);
        if ($packed === null) {
            return 'unknown';
        }
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $packed = substr($packed, 12);
        }
        if (strlen($packed) === 4) {
            return (string) inet_ntop($packed);
        }

        return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /**
     * RFC 5952 text of an address, IPv4-mapped IPv6 written as IPv4; null when not an IP.
     */
    public static function canonical(string $ip): ?string
    {
        $packed = IpRange::pack($ip);
        if ($packed === null) {
            return null;
        }
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $packed = substr($packed, 12);
        }
        $text = inet_ntop($packed);

        return $text === false ? null : $text;
    }

    /**
     * Lowercase host as seen by the browser, with ":port" only when not the scheme default.
     */
    public function audience(ServerRequestInterface $request): string
    {
        $trusted = $this->isTrusted(self::peer($request));
        $scheme = strtolower($request->getUri()->getScheme());
        if ($scheme === '') {
            $https = $request->getServerParams()['HTTPS'] ?? '';
            $scheme = $https !== '' && strtolower((string) $https) !== 'off' ? 'https' : 'http';
        }
        $host = '';
        if ($trusted) {
            $forwardedProto = strtolower(trim(explode(',', $request->getHeaderLine('x-forwarded-proto'))[0]));
            if ($forwardedProto === 'http' || $forwardedProto === 'https') {
                $scheme = $forwardedProto;
            }
            $host = trim(explode(',', $request->getHeaderLine('x-forwarded-host'))[0]);
        }
        if ($host === '') {
            $host = trim($request->getHeaderLine('host'));
        }
        if ($host === '') {
            $host = $request->getUri()->getHost();
            $port = $request->getUri()->getPort();
            if ($port !== null && $host !== '') {
                $host .= ':' . $port;
            }
        }

        return self::normalizeAudience($host, $scheme);
    }

    public static function normalizeAudience(string $host, string $scheme): string
    {
        $host = strtolower(trim($host));
        $port = null;
        if (str_starts_with($host, '[')) {
            $end = strpos($host, ']');
            if ($end !== false) {
                $rest = substr($host, $end + 1);
                $name = substr($host, 0, $end + 1);
                if (str_starts_with($rest, ':')) {
                    $port = substr($rest, 1);
                }
                $host = $name;
            }
        } elseif (substr_count($host, ':') === 1) {
            [$host, $port] = explode(':', $host, 2);
        }
        $default = $scheme === 'https' ? '443' : ($scheme === 'http' ? '80' : null);
        if ($port === null || $port === '' || $port === $default) {
            return $host;
        }

        return $host . ':' . $port;
    }

    /**
     * Truncated IP for unverified client reports: IPv4 last octet 0; IPv6 first three groups then "::".
     */
    public static function truncate(?string $ip): ?string
    {
        if ($ip === null) {
            return null;
        }
        $packed = IpRange::pack($ip);
        if ($packed === null) {
            return null;
        }
        if (strlen($packed) === 4) {
            return implode('.', array_slice(array_map('ord', str_split($packed)), 0, 3)) . '.0';
        }
        $groups = array_values(unpack('n8', $packed));

        return implode(':', array_map('dechex', array_slice($groups, 0, 3))) . '::';
    }
}
