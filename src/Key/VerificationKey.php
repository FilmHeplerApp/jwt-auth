<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Key;

use FilmHelper\JwtAuth\Algorithm\EdDsa;
use FilmHelper\JwtAuth\Algorithm\Hs256;
use FilmHelper\JwtAuth\Algorithm\Rs256;
use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use LogicException;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * The key is bound to its algorithm, so the algorithm cannot be substituted through the token header.
 *
 * Key bytes never appear in dumps, and serialization is forbidden.
 */
final readonly class VerificationKey
{
    private SensitiveParameterValue $material;


    /**
     * @param  string  $publicKey32Bytes  raw Ed25519 key bytes, not base64
     *
     * @throws InvalidKeyException
     */
    public static function eddsa(string $kid, #[SensitiveParameter] string $publicKey32Bytes): self
    {
        KeyConstraints::assertLength($publicKey32Bytes, SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);

        return new self($kid, EdDsa::NAME, $publicKey32Bytes);
    }

    /**
     * @param  string  $secret  at least 32 bytes
     *
     * @throws InvalidKeyException
     */
    public static function hs256(string $kid, #[SensitiveParameter] string $secret): self
    {
        KeyConstraints::assertHmacSecret($secret);

        return new self($kid, Hs256::NAME, $secret);
    }

    /**
     * @param  string  $pemPublicKey  PEM-encoded RSA key, at least 2048 bits
     *
     * @throws InvalidKeyException
     */
    public static function rs256(string $kid, #[SensitiveParameter] string $pemPublicKey): self
    {
        KeyConstraints::assertPem($pemPublicKey);
        KeyConstraints::assertRsa(openssl_pkey_get_public($pemPublicKey));

        return new self($kid, Rs256::NAME, $pemPublicKey);
    }

    public function kid(): string
    {
        return $this->kid;
    }

    public function algorithm(): string
    {
        return $this->algorithm;
    }

    /** Key value. For HS256 it is a secret: do not log it. */
    public function material(): string
    {
        return $this->material->getValue();
    }

    public function __debugInfo(): array
    {
        return ['kid' => $this->kid, 'algorithm' => $this->algorithm];
    }

    public function __serialize(): array
    {
        throw new LogicException('Keys cannot be serialized.');
    }


    private function __construct(
        private string               $kid,
        private string               $algorithm,
        #[SensitiveParameter] string $material,
    ) {
        KeyConstraints::assertKid($kid);

        $this->material = new SensitiveParameterValue($material);
    }
}
