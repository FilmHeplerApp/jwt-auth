<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Algorithm;

use FilmHelper\JwtAuth\Exception\UnsupportedAlgorithmException;

final class AlgorithmRegistry
{
    public const array SUPPORTED = [EdDsa::NAME, Hs256::NAME, Rs256::NAME];


    public static function get(string $name): SignatureAlgorithm
    {
        return match ($name) {
            EdDsa::NAME => new EdDsa,
            Hs256::NAME => new Hs256,
            Rs256::NAME => new Rs256,
            default => throw new UnsupportedAlgorithmException,
        };
    }
}
