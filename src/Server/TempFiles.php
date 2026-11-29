<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use RuntimeException;

/**
 * Temporary files of one request, deleted on every exit path.
 */
final class TempFiles
{
    /** @var list<string> */
    private array $paths = [];

    public function __construct(private readonly ?string $dir = null)
    {
    }

    public function create(): string
    {
        $path = tempnam($this->dir ?? sys_get_temp_dir(), 'sealcomms');
        if ($path === false) {
            throw new RuntimeException('sealcomms: cannot create a temporary file');
        }
        $this->paths[] = $path;

        return $path;
    }

    public function cleanup(): void
    {
        foreach ($this->paths as $path) {
            if (is_file($path)) {
                @unlink($path);
            }
        }
        $this->paths = [];
    }

    /**
     * @return list<string>
     */
    public function paths(): array
    {
        return $this->paths;
    }

    public function __destruct()
    {
        $this->cleanup();
    }
}
