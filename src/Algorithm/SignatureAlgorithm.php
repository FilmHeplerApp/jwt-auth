<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Algorithm;

use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;

/** JWT signature algorithm. */
interface SignatureAlgorithm
{
    /** Value of the `alg` field in the JWT header. */
    public function name(): string;

    /**
     * Returns the signature as raw bytes, without base64url.
     *
     * @throws InvalidKeyException the key belongs to another algorithm
     */
    public function sign(string $signingInput, SigningKey $key): string;

    /**
     * Verifies the signature. Returns false on an invalid signature and does not throw.
     *
     * @param  string  $signature  raw signature bytes
     *
     * @throws InvalidKeyException the key belongs to another algorithm
     */
    public function verify(string $signingInput, string $signature, VerificationKey $key): bool;
}
