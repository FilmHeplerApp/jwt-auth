<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Key;

use FilmHelper\JwtAuth\Algorithm\AlgorithmRegistry;
use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use FilmHelper\JwtAuth\Exception\UnknownKeyException;

/** The active signing key and all keys that still verify issued tokens. */
final readonly class KeySet
{
    private const string PAIR_CHECK_INPUT = 'jwt-auth key pair check';


    /** @var array<array-key, VerificationKey> */
    private array $verificationKeys;


    /**
     * Signs a probe string with the active key and verifies it with the matching key,
     * so a private key paired with the wrong public key fails at startup.
     *
     * @throws InvalidKeyException the signing key has no matching verification key, the keys are not a pair, or key ids repeat
     */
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

        $algorithm = AlgorithmRegistry::get($activeSigningKey->algorithm());

        if (!$algorithm->verify(self::PAIR_CHECK_INPUT, $algorithm->sign(self::PAIR_CHECK_INPUT, $activeSigningKey), $pair)) {
            throw new InvalidKeyException('Active signing key does not match its verification key.');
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
