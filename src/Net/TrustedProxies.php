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
        if (!$this->isTrusted($peer)) {
            return $peer;
        }
        $forwarded = $request->getHeaderLine('x-forwarded-for');
        if ($forwarded === '') {
            return $peer;
        }
        $hops = array_reverse(array_map('trim', explode(',', $forwarded)));
        $candidate = $peer;
        foreach ($hops as $hop) {
            if (IpRange::pack($hop) === null) {
                break;
            }
            $candidate = trim($hop, '[]');
            if (!$this->isTrusted($candidate)) {
                break;
            }
        }

        return $candidate;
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
