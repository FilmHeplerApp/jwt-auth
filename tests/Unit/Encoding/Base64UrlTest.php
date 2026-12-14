<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Encoding;

use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Exception\MalformedTokenException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class Base64UrlTest extends TestCase
{
    #[Test]
    public function round_trip(): void
    {
        for ($length = 0; $length <= 100; $length++) {
            $bytes = $length === 0 ? '' : random_bytes($length);

            self::assertSame($bytes, Base64Url::decode(Base64Url::encode($bytes)));
        }
    }

    #[Test]
    #[TestWith(['YQ=='])]
    #[TestWith(['ab+d'])]
    #[TestWith(['ab/d'])]
    #[TestWith(['ab d'])]
    #[TestWith(["YWJj\n"])]
    #[TestWith(['YWJjZ'])]
    #[TestWith(['YR'])]
    public function rejects_invalid_text(string $text): void
    {
        $this->expectException(MalformedTokenException::class);

        Base64Url::decode($text);
    }
}
