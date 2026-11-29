<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use Predis\ClientInterface;
use Predis\Command\CommandInterface;
use Predis\Connection\ConnectionException;

/**
 * In-memory stand-in for a predis client implementing the commands RedisNonceStore uses.
 */
final class FakePredis implements ClientInterface
{
    /** @var array<string, string> */
    public array $data = [];

    /** @var array<string, int> */
    public array $ttl = [];

    public bool $down = false;

    public ?string $policy = 'noeviction';

    public bool $configRefused = false;

    public function getCommandFactory()
    {
        throw new \LogicException('not supported');
    }

    public function getOptions()
    {
        throw new \LogicException('not supported');
    }

    public function connect()
    {
    }

    public function disconnect()
    {
    }

    public function getConnection()
    {
        throw new \LogicException('not supported');
    }

    public function createCommand($method, $arguments = [])
    {
        throw new \LogicException('not supported');
    }

    public function executeCommand(CommandInterface $command)
    {
        throw new \LogicException('not supported');
    }

    public function __call($method, $arguments)
    {
        if ($this->down) {
            throw new \RuntimeException('connection refused');
        }
        switch (strtolower($method)) {
            case 'set':
                [$key, $value] = $arguments;
                $options = array_map(static fn ($v) => is_string($v) ? strtoupper($v) : $v, array_slice($arguments, 2));
                if (in_array('NX', $options, true) && array_key_exists($key, $this->data)) {
                    return null;
                }
                $this->data[$key] = $value;
                $ex = array_search('EX', $options, true);
                if ($ex !== false) {
                    $this->ttl[$key] = (int) $options[$ex + 1];
                }

                return new \Predis\Response\Status('OK');
            case 'config':
                if ($this->configRefused) {
                    throw new \Predis\Response\ServerException("ERR unknown command 'CONFIG'");
                }

                return $this->policy === null ? [] : ['maxmemory-policy' => $this->policy];
            case 'eval':
                [$script, $count, $key] = $arguments;
                if (str_contains($script, 'INCRBY')) {
                    $this->data[$key] = (string) ((int) ($this->data[$key] ?? 0) + (int) $arguments[3]);
                    $this->ttl[$key] ??= (int) $arguments[4];

                    return (int) $this->data[$key];
                }
                $value = $this->data[$key] ?? null;
                unset($this->data[$key], $this->ttl[$key]);

                return $value;
        }
        throw new \LogicException('unsupported command ' . $method);
    }
}
