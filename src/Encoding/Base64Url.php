<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Encoding;

use FilmHelper\JwtAuth\Exception\MalformedTokenException;
use SensitiveParameter;

final class Base64Url
{
    public static function encode(#[SensitiveParameter] string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Strict decoder: rejects padding, foreign characters and non-canonical strings.
     *
     * @throws MalformedTokenException
     */
    public static function decode(#[SensitiveParameter] string $text): string
    {
        if (preg_match('/\A[A-Za-z0-9\-_]*\z/', $text) !== 1 || strlen($text) % 4 === 1) {
            throw new MalformedTokenException('Invalid base64url value.');
        }

        $padded = str_pad(strtr($text, '-_', '+/'), intdiv(strlen($text) + 3, 4) * 4, '=');
        $bytes = base64_decode($padded, true);

        if ($bytes === false || self::encode($bytes) !== $text) {
            throw new MalformedTokenException('Invalid base64url value.');
        }

        return $bytes;
    }
}
