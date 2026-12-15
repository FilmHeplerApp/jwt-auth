<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Algorithm;

use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use FilmHelper\JwtAuth\Key\KeyConstraints;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;

final readonly class Rs256 implements SignatureAlgorithm
{
    public const string NAME = 'RS256';


    public function name(): string
    {
        return self::NAME;
    }

    public function sign(string $signingInput, SigningKey $key): string
    {
        KeyConstraints::assertAlgorithm($key, self::NAME);

        if (!openssl_sign($signingInput, $signature, $key->material(), OPENSSL_ALGO_SHA256)) {
            throw new InvalidKeyException('RS256 signing failed.');
        }

        return $signature;
    }

    public function verify(string $signingInput, string $signature, VerificationKey $key): bool
    {
        KeyConstraints::assertAlgorithm($key, self::NAME);

        return openssl_verify($signingInput, $signature, $key->material(), OPENSSL_ALGO_SHA256) === 1;
    }
}
