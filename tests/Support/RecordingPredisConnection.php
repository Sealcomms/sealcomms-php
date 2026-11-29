<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use Predis\Command\CommandInterface;
use Predis\Connection\NodeConnectionInterface;
use Predis\Connection\Parameters;
use Predis\Response\Status;

/**
 * A predis node connection executing the few commands RedisNonceStore sends, in memory, after the client's
 * own processing (such as its key prefix). It records the keys every command touched.
 */
final class RecordingPredisConnection implements NodeConnectionInterface
{
    /** @var array<string, string> */
    public array $data = [];

    /** @var list<string> */
    public array $touched = [];

    public function __toString(): string
    {
        return 'recording:6379';
    }

    public function getResource()
    {
        return null;
    }

    public function getParameters()
    {
        return new Parameters(['host' => 'recording', 'port' => 6379, 'database' => 3]);
    }

    public function addConnectCommand(CommandInterface $command)
    {
    }

    public function read()
    {
        return null;
    }

    public function connect()
    {
    }

    public function disconnect()
    {
    }

    public function isConnected()
    {
        return true;
    }

    public function writeRequest(CommandInterface $command)
    {
    }

    public function readResponse(CommandInterface $command)
    {
        return $this->executeCommand($command);
    }

    public function executeCommand(CommandInterface $command)
    {
        $args = $command->getArguments();
        switch ($command->getId()) {
            case 'SET':
                $key = $args[0];
                $this->touched[] = $key;
                if (in_array('NX', array_map('strtoupper', array_map('strval', $args)), true) && isset($this->data[$key])) {
                    return null;
                }
                $this->data[$key] = (string) $args[1];

                return new Status('OK');
            case 'EVAL':
                $script = $args[0];
                $key = $args[2];
                $this->touched[] = $key;
                if (str_contains($script, 'INCRBY')) {
                    $this->data[$key] = (string) ((int) ($this->data[$key] ?? 0) + (int) $args[3]);

                    return (int) $this->data[$key];
                }
                $value = $this->data[$key] ?? null;
                unset($this->data[$key]);

                return $value;
            case 'CONFIG':
                return ['maxmemory-policy', 'noeviction'];
        }
        throw new \LogicException('unsupported command ' . $command->getId());
    }
}
