<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Random;

use DateTimeImmutable;
use FilmHelper\JwtAuth\Clock\SystemClock;
use FilmHelper\JwtAuth\Random\SecureRandomGenerator;
use FilmHelper\JwtAuth\Random\Ulid;
use FilmHelper\JwtAuth\Tests\Support\FixedClock;
use FilmHelper\JwtAuth\Tests\Support\SequenceRandomGenerator;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class UlidTest extends TestCase
{
    #[Test]
    public function encodes_time_and_randomness(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('@1469918176.385'));

        self::assertSame('01ARYZ6S410000000000000001', new Ulid($clock, new SequenceRandomGenerator)->generate());
    }

    #[Test]
    public function is_unique_and_well_formed(): void
    {
        $ulid = new Ulid(new SystemClock, new SecureRandomGenerator);
        $first = $ulid->generate();

        self::assertMatchesRegularExpression('/\A[0-7][0-9A-HJKMNP-TV-Z]{25}\z/', $first);
        self::assertNotSame($first, $ulid->generate());
    }
}
