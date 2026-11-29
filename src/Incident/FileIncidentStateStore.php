<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use RuntimeException;

/**
 * Incident state in a local directory: shared by every PHP-FPM worker and request of the host, independent of Redis.
 * Each key is a file holding its expiry; creation uses exclusive open, so one caller wins a claim.
 */
final class FileIncidentStateStore implements IncidentStateStore
{
    public function __construct(private readonly string $directory)
    {
    }

    /**
     * Directory under the system temporary directory, one per application (keyed by $scope).
     */
    public static function forScope(string $scope): self
    {
        return new self(rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sealcomms-incidents-' . substr(hash('sha256', $scope), 0, 16));
    }

    public function claim(string $key, int $ttlSeconds): bool
    {
        $path = $this->path($key);
        $expires = @file_get_contents($path);
        if ($expires !== false && (int) $expires > time()) {
            return false;
        }
        if ($expires !== false) {
            @unlink($path);
        }
        $handle = @fopen($path, 'x');
        if ($handle === false) {
            if (!is_dir($this->directory)) {
                throw new RuntimeException('sealcomms: incident state directory is not writable');
            }

            return false;
        }
        fwrite($handle, (string) (time() + max(1, $ttlSeconds)));
        fclose($handle);

        return true;
    }

    public function release(string $key): bool
    {
        return @unlink($this->path($key));
    }

    private function path(string $key): string
    {
        if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
            throw new RuntimeException('sealcomms: cannot create the incident state directory');
        }

        return $this->directory . DIRECTORY_SEPARATOR . hash('sha256', $key);
    }
}
