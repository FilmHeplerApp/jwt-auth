<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Clock;

use DateMalformedStringException;
use DateTimeImmutable;
use DateTimeZone;

final readonly class SystemClock implements ClockInterface
{
    /**
     * @throws DateMalformedStringException
     */
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
