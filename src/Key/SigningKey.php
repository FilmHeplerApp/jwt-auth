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
final readonly class SigningKey
{
    private SensitiveParameterValue $material;


    /**
     * @param  string  $secretKey64Bytes  raw Ed25519 key bytes, not base64
     *
     * @throws InvalidKeyException
     */
    public static function eddsa(string $kid, #[SensitiveParameter] string $secretKey64Bytes): self
    {
        KeyConstraints::assertLength($secretKey64Bytes, SODIUM_CRYPTO_SIGN_SECRETKEYBYTES);

        return new self($kid, EdDsa::NAME, $secretKey64Bytes);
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
     * @param  string  $pemPrivateKey  PEM-encoded RSA key, at least 2048 bits
     *
     * @throws InvalidKeyException
     */
    public static function rs256(string $kid, #[SensitiveParameter] string $pemPrivateKey): self
    {
        KeyConstraints::assertPem($pemPrivateKey);
        KeyConstraints::assertRsa(openssl_pkey_get_private($pemPrivateKey));

        return new self($kid, Rs256::NAME, $pemPrivateKey);
    }

    public function kid(): string
    {
        return $this->kid;
    }

    public function algorithm(): string
    {
        return $this->algorithm;
    }

    /** Secret key value. Do not log it. */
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
