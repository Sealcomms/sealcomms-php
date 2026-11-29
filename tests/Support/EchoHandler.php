<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use Nyholm\Psr7\Response;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\UploadedFileInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Host action used in tests: echoes what it received, or returns a configured response.
 */
final class EchoHandler implements RequestHandlerInterface
{
    public ?ServerRequestInterface $last = null;
    public int $calls = 0;

    /** @var (callable(ServerRequestInterface): ResponseInterface)|null */
    public $respond = null;

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $this->last = $request;
        $this->calls++;
        if ($this->respond !== null) {
            return ($this->respond)($request);
        }
        $body = (string) $request->getBody();

        return new Response(200, ['content-type' => 'application/json', 'x-host' => 'yes'], json_encode([
            'method' => $request->getMethod(),
            'parsed' => $request->getParsedBody(),
            'query' => $request->getQueryParams(),
            'files' => self::describe($request->getUploadedFiles()),
            'body_length' => strlen($body),
            'proof_header' => $request->hasHeader('x-sealcomms-proof'),
        ]));
    }

    /**
     * @param array<array-key, mixed> $files
     *
     * @return array<array-key, mixed>
     */
    private static function describe(array $files): array
    {
        $out = [];
        foreach ($files as $key => $file) {
            if ($file instanceof UploadedFileInterface) {
                $file->getStream()->rewind();
                $out[$key] = [
                    'name' => $file->getClientFilename(),
                    'type' => $file->getClientMediaType(),
                    'size' => $file->getSize(),
                    'sha256' => hash('sha256', (string) $file->getStream()),
                ];
            } elseif (is_array($file)) {
                $out[$key] = self::describe($file);
            }
        }

        return $out;
    }
}
