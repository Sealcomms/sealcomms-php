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
 *   $HOME/.cache/sealcomms, then <temp>/sealcomms-<uid>. A location another local user pre-created (or any other
 *   failure) is skipped, never trusted; if none works, the state is kept in memory with a warning. Startup is
 *   therefore never blocked by a shared temporary directory, and state is never written where others can tamper.
 */
final class IncidentStateStores
{
    public static function default(?string $directory = null, bool $trustDirOwner = false, ?LoggerInterface $logger = null, string $scope = ''): IncidentStateStore
    {
        if ($directory !== null && $directory !== '') {
            return new FileIncidentStateStore($directory, $trustDirOwner);
        }
        $suffix = $scope === '' ? '' : '-' . substr(hash('sha256', $scope), 0, 12);
        foreach (self::candidates() as $base) {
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
    private static function candidates(): array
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
        $out[] = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sealcomms-' . $uid;

        return $out;
    }
}
