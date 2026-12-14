<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Encoding;

use FilmHelper\JwtAuth\Encoding\Json;
use FilmHelper\JwtAuth\Exception\MalformedTokenException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class JsonTest extends TestCase
{
    #[Test]
    public function round_trip_without_escaping(): void
    {
        $json = Json::encode(['url' => 'https://example.com/Кино']);

        self::assertSame('{"url":"https://example.com/Кино"}', $json);
        self::assertSame(['url' => 'https://example.com/Кино'], Json::decode($json));
        self::assertSame([], Json::decode('{}'));
    }

    #[Test]
    #[TestWith([''])]
    #[TestWith(['{'])]
    #[TestWith(['[]'])]
    #[TestWith(['["a"]'])]
    #[TestWith(['"text"'])]
    #[TestWith(['{"a":[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]}'])]
    public function rejects_invalid_json(string $json): void
    {
        $this->expectException(MalformedTokenException::class);

        Json::decode($json);
    }
}
