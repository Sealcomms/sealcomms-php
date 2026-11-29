<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use Psr\Log\LoggerInterface;
use RuntimeException;

/**
 * Chooses the default incident state store.
 *
 * - An explicit directory (config "incident_state_dir") must be private (0700, owned by the process user);
 *   otherwise startup fails, as an operator asked for it.
 * - Without one, the first private per-user location that works is used: $XDG_RUNTIME_DIR/sealcomms, then
 *   $HOME/.cache/sealcomms, then <temp>/sealcomms-<uid>-<tag>, where <tag> is an HMAC of the user id under the
 *   transport secret key, so another local user cannot predict and pre-create it. A location that is not private
 *   (or any other failure) is skipped, never trusted; if none works, the state is kept in memory, and the server
 *   raises the incident incident_state_unavailable. Startup is never blocked by a shared temporary directory, and
 *   state is never written where others can tamper.
 */
final class IncidentStateStores
{
    /**
     * @param string|null $secret key for the unpredictable temporary directory name (the transport secret key)
     */
    public static function default(?string $directory = null, bool $trustDirOwner = false, ?LoggerInterface $logger = null, string $scope = '', #[\SensitiveParameter] ?string $secret = null): IncidentStateStore
    {
        if ($directory !== null && $directory !== '') {
            return new FileIncidentStateStore($directory, $trustDirOwner);
        }
        $suffix = $scope === '' ? '' : '-' . substr(hash('sha256', $scope), 0, 12);
        foreach (self::candidates($secret, $scope) as $base) {
            try {
                return new FileIncidentStateStore($base . $suffix, $trustDirOwner);
            } catch (RuntimeException) {
                continue;
            }
        }
        $logger?->warning('sealcomms: no private incident state directory; state incidents are deduplicated per process only (set incident_state_dir)');

        return new InMemoryIncidentStateStore();
    }

    /**
     * @return list<string>
     */
    private static function candidates(?string $secret, string $scope): array
    {
        $out = [];
        $runtime = getenv('XDG_RUNTIME_DIR');
        if (is_string($runtime) && $runtime !== '' && is_dir($runtime)) {
            $out[] = rtrim($runtime, '/') . '/sealcomms';
        }
        $home = getenv('HOME');
        if (is_string($home) && $home !== '' && is_dir($home) && is_writable($home)) {
            $out[] = rtrim($home, '/') . '/.cache/sealcomms';
        }
        $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : 'u';
        if ($secret !== null && $secret !== '') {
            $tag = substr(hash_hmac('sha256', 'sealcomms-v1/incident-state-dir|' . $uid . '|' . $scope, $secret), 0, 24);
            $out[] = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sealcomms-' . $uid . '-' . $tag;
        }

        return $out;
    }
}
