<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Clock\ClockInterface;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Incident\IncidentEmitter;
use Sealcomms\Incident\IncidentEvent;
use Sealcomms\Incident\IncidentState;
use Sealcomms\Protocol;
use Sealcomms\Time\TimeFormat;

/**
 * Builds the clear mechanism error body of SPEC 5.6 and emits the mapped incident (SPEC 11, 12).
 */
final class ErrorResponder
{
    public function __construct(private readonly IncidentEmitter $incidents, private readonly ClockInterface $clock)
    {
    }

    public function respond(SealcommsException $error, IncidentContext $context): PlainResponse
    {
        $this->emit($error->errorCode, $context, $error->reason);

        return self::body($error->errorCode, $this->clock->now()->getTimestamp());
    }

    public function emit(ErrorCode $code, IncidentContext $context, ?string $reason = null): void
    {
        $type = $code->incidentType();
        if ($type === null) {
            return;
        }
        $this->incidents->emit(new IncidentEvent(
            $type,
            $type->isState() ? IncidentState::Raise : null,
            true,
            $code->value,
            $code->httpStatus(),
            $context->toArray($reason),
        ));
    }

    public static function body(ErrorCode $code, int $now): PlainResponse
    {
        return PlainResponse::json(
            $code->httpStatus(),
            ['sealcomms_error' => ['code' => $code->value, 'server_time' => TimeFormat::format($now)]],
            [Protocol::HEADER_ERROR => $code->value],
        );
    }
}
