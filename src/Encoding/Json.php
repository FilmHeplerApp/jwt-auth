<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Encoding;

use FilmHelper\JwtAuth\Exception\MalformedTokenException;
use JsonException;
use SensitiveParameter;

final class Json
{
    private const int MAX_DEPTH = 16;


    /**
     * @throws JsonException
     */
    public static function encode(array $data): string
    {
        return json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * @return array<array-key, mixed>
     *
     * @throws MalformedTokenException
     */
    public static function decode(#[SensitiveParameter] string $json): array
    {
        try {
            $data = json_decode($json, true, self::MAX_DEPTH, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (JsonException) {
            throw new MalformedTokenException('Invalid JSON.');
        }

        if (!is_array($data) || !str_starts_with(ltrim($json), '{')) {
            throw new MalformedTokenException('JSON object expected.');
        }

        return $data;
    }
}
