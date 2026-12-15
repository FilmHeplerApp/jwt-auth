<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Algorithm;

use FilmHelper\JwtAuth\Key\KeyConstraints;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;
use SodiumException;

final readonly class EdDsa implements SignatureAlgorithm
{
    public const string NAME = 'EdDSA';


    public function name(): string
    {
        return self::NAME;
    }

    /**
     * @throws SodiumException
     */
    public function sign(string $signingInput, SigningKey $key): string
    {
        KeyConstraints::assertAlgorithm($key, self::NAME);

        return sodium_crypto_sign_detached($signingInput, $key->material());
    }

    /**
     * @throws SodiumException
     */
    public function verify(
        string          $signingInput,
        string          $signature,
        VerificationKey $key,
    ): bool {
        KeyConstraints::assertAlgorithm($key, self::NAME);

        return strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES
            && sodium_crypto_sign_verify_detached($signature, $signingInput, $key->material());
    }
}
