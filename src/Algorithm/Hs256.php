<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Algorithm;

use FilmHelper\JwtAuth\Key\KeyConstraints;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;

final readonly class Hs256 implements SignatureAlgorithm
{
    public const string NAME = 'HS256';


    public function name(): string
    {
        return self::NAME;
    }

    public function sign(string $signingInput, SigningKey $key): string
    {
        KeyConstraints::assertAlgorithm($key, self::NAME);

        return hash_hmac('sha256', $signingInput, $key->material(), true);
    }

    public function verify(
        string          $signingInput,
        string          $signature,
        VerificationKey $key,
    ): bool {
        KeyConstraints::assertAlgorithm($key, self::NAME);

        return hash_equals(hash_hmac('sha256', $signingInput, $key->material(), true), $signature);
    }
}
