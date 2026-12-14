<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Key;

use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use FilmHelper\JwtAuth\Exception\UnknownKeyException;

/** The active signing key and all keys that still verify issued tokens. */
final readonly class KeySet
{
    /** @var array<array-key, VerificationKey> */
    private array $verificationKeys;


    /** @throws InvalidKeyException the signing key has no matching verification key, or key ids repeat */
    public function __construct(private SigningKey $activeSigningKey, VerificationKey ...$verificationKeys)
    {
        $keysById = [];

        foreach ($verificationKeys as $key) {
            if (isset($keysById[$key->kid()])) {
                throw new InvalidKeyException('Verification key ids must be unique.');
            }

            $keysById[$key->kid()] = $key;
        }

        $pair = $keysById[$activeSigningKey->kid()] ?? null;

        if ($pair?->algorithm() !== $activeSigningKey->algorithm()) {
            throw new InvalidKeyException('Active signing key has no matching verification key.');
        }

        $this->verificationKeys = $keysById;
    }

    public function signingKey(): SigningKey
    {
        return $this->activeSigningKey;
    }

    /** @throws UnknownKeyException */
    public function verificationKey(string $kid): VerificationKey
    {
        return $this->verificationKeys[$kid] ?? throw new UnknownKeyException;
    }
}
