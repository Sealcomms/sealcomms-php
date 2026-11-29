<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use RuntimeException;

/**
 * Incident state in a local directory: shared by every PHP-FPM worker and request of the host, independent of Redis.
 *
 * The directory must belong to the process user with mode 0700; otherwise the store refuses to start (never falls
 * back to a shared directory). A claim writes a private temporary file and publishes it with link(), which fails when
 * the key exists, so exactly one caller holds it; an expired key is first moved away with rename(), which only one
 * caller can do.
 */
final class FileIncidentStateStore implements IncidentStateStore
{
    /**
     * @throws RuntimeException when the directory cannot be created or is not private to the process user
     */
    public function __construct(private readonly string $directory)
    {
        if (!is_dir($directory)) {
            $old = umask(0077);
            $created = @mkdir($directory, 0700, true);
            umask($old);
            if (!$created && !is_dir($directory)) {
                throw new RuntimeException('sealcomms: cannot create the incident state directory');
            }
        }
        clearstatcache(true, $directory);
        if (is_link($directory) || (fileperms($directory) & 0777) !== 0700) {
            throw new RuntimeException('sealcomms: the incident state directory must have mode 0700');
        }
        if (function_exists('posix_geteuid') && fileowner($directory) !== posix_geteuid()) {
            throw new RuntimeException('sealcomms: the incident state directory must belong to the process user');
        }
    }

    /**
     * Private directory under the system temporary directory, one per application (keyed by $scope).
     */
    public static function forScope(string $scope): self
    {
        $user = function_exists('posix_geteuid') ? (string) posix_geteuid() : (string) get_current_user();

        return new self(rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sealcomms-incidents-' . substr(hash('sha256', $scope . '|' . $user), 0, 16));
    }

    public function claim(string $key, int $ttlSeconds): bool
    {
        $path = $this->path($key);
        $temp = $path . '.' . bin2hex(random_bytes(8)) . '.tmp';
        if (@file_put_contents($temp, (string) (time() + max(1, $ttlSeconds))) === false) {
            throw new RuntimeException('sealcomms: incident state directory is not writable');
        }
        try {
            for ($attempt = 0; $attempt < 2; $attempt++) {
                if (@link($temp, $path)) {
                    return true;
                }
                $expires = @file_get_contents($path);
                if ($expires === false) {
                    continue;
                }
                if ((int) $expires > time()) {
                    return false;
                }
                $stale = $path . '.' . bin2hex(random_bytes(8)) . '.stale';
                if (!@rename($path, $stale)) {
                    return false;
                }
                @unlink($stale);
            }

            return false;
        } finally {
            @unlink($temp);
        }
    }

    public function release(string $key): bool
    {
        return @unlink($this->path($key));
    }

    private function path(string $key): string
    {
        return $this->directory . DIRECTORY_SEPARATOR . hash('sha256', $key);
    }
}
