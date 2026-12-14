<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Clock;

use DateTimeImmutable;

/** Source of the current time. Replaced in tests to control token lifetimes. */
interface ClockInterface
{
    public function now(): DateTimeImmutable;
}
