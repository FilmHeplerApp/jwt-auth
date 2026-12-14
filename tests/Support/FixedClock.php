<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Support;

use DateTimeImmutable;
use FilmHelper\JwtAuth\Clock\ClockInterface;

final class FixedClock implements ClockInterface
{
    public function __construct(private DateTimeImmutable $now = new DateTimeImmutable('2026-12-01T12:00:00Z')) {}

    public function now(): DateTimeImmutable
    {
        return $this->now;
    }

    public function advance(int $seconds): void
    {
        $this->now = $this->now->modify(sprintf('%+d seconds', $seconds));
    }
}
