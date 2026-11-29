<?php

declare(strict_types=1);

namespace Sealcomms\Http;

/**
 * PSR-7 request attributes set by the middleware for the host action.
 */
final class Attributes
{
    /** Sealcomms\Server\OpenedRequest of the current request. */
    public const OPENED = 'sealcomms.opened';

    /** Raw 32-byte binding key; set on handshake routes so the login action can call SessionBinding::attach(). */
    public const BINDING = 'sealcomms.binding';

    /** true on handshake routes. */
    public const HANDSHAKE_ROUTE = 'sealcomms.handshake_route';

    /** Session id resolved through SessionBinding, on session routes. */
    public const SESSION_ID = 'sealcomms.session_id';

    /** Verified BFF client id of the request, or null for a direct request; pass it to SessionBinding::attach(). */
    public const BFF_CLIENT = 'sealcomms.bff_client';

    /** true when the request came through a verified BFF. */
    public const VIA_BFF = 'sealcomms.via_bff';

    private function __construct()
    {
    }
}
