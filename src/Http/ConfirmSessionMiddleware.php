<?php

declare(strict_types=1);

namespace Sealcomms\Http;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Session\SessionBinding;

/**
 * Place after the host's authentication middleware, inside SealcommsMiddleware: the session the host finally used
 * must be the one Sealcomms resolved (SessionBinding::confirm, SPEC 7.7). Otherwise it throws missing_key, which
 * SealcommsMiddleware answers with a clear 401 before the action runs.
 */
final class ConfirmSessionMiddleware implements MiddlewareInterface
{
    public function __construct(private readonly SessionBinding $sessions)
    {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $sessionId = $request->getAttribute(Attributes::SESSION_ID);
        if (is_string($sessionId) && !$this->sessions->confirm($request, $sessionId)) {
            throw SealcommsException::of(ErrorCode::MissingKey, 'host session differs');
        }

        return $handler->handle($request);
    }
}
