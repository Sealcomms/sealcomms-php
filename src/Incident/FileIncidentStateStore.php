<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use RuntimeException;

/**
 * Incident state in a local directory: shared by every PHP-FPM worker and request of the host, independent of Redis.
 *
 * The directory must belong to the process user with mode 0700, otherwise the constructor throws. Ownership needs
 * ext-posix; without it the store refuses unless $trustDirOwner is set. Every claim and release holds an exclusive
 * flock() on a per-key lock file, so the read-check-write of an expired key cannot race: one caller holds a claim.
 */
final class FileIncidentStateStore implements IncidentStateStore
{
    /**
     * @throws RuntimeException when the directory cannot be created or is not private to the process user
     */
    public function __construct(private readonly string $directory, bool $trustDirOwner = false)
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
        if (function_exists('posix_geteuid')) {
            if (fileowner($directory) !== posix_geteuid()) {
                throw new RuntimeException('sealcomms: the incident state directory must belong to the process user');
            }
        } elseif (!$trustDirOwner) {
            throw new RuntimeException('sealcomms: ext-posix is needed to verify the incident state directory owner (or set trust_dir_owner)');
        }
    }

    /**
     * @deprecated use IncidentStateStores::default(); kept for compatibility
     */
    public static function forScope(string $scope): self
    {
        $user = function_exists('posix_geteuid') ? (string) posix_geteuid() : (string) get_current_user();

        return new self(rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sealcomms-incidents-' . substr(hash('sha256', $scope . '|' . $user), 0, 16));
    }

    public function claim(string $key, int $ttlSeconds): bool
    {
        $path = $this->path($key);

        return $this->locked($path, static function () use ($path, $ttlSeconds): bool {
            $expires = @file_get_contents($path);
            if ($expires !== false && (int) $expires > time()) {
                return false;
            }
            $temp = $path . '.' . bin2hex(random_bytes(8)) . '.tmp';
            if (@file_put_contents($temp, (string) (time() + max(1, $ttlSeconds))) === false || !@rename($temp, $path)) {
                @unlink($temp);
                throw new RuntimeException('sealcomms: incident state directory is not writable');
            }

            return true;
        });
    }

    public function release(string $key): bool
    {
        $path = $this->path($key);

        return $this->locked($path, static fn (): bool => @unlink($path));
    }

    /**
     * @template T
     *
     * @param callable(): T $action
     *
     * @return T
     */
    private function locked(string $path, callable $action): mixed
    {
        $lock = @fopen($path . '.lock', 'c');
        if ($lock === false) {
            throw new RuntimeException('sealcomms: cannot open the incident state lock');
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                throw new RuntimeException('sealcomms: cannot lock the incident state');
            }

            return $action();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function path(string $key): string
    {
        return $this->directory . DIRECTORY_SEPARATOR . hash('sha256', $key);
    }
}
