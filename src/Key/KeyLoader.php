<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Key;

use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use SensitiveParameter;

/** Loads Ed25519 keys in the form printed by bin/jwt-keygen. */
final class KeyLoader
{
    /** @throws InvalidKeyException */
    public static function eddsaFromBase64(string $kid, #[SensitiveParameter] string $base64Secret): SigningKey
    {
        return SigningKey::eddsa($kid, self::decode($base64Secret));
    }

    /** @throws InvalidKeyException */
    public static function eddsaPublicFromBase64(string $kid, #[SensitiveParameter] string $base64PublicKey): VerificationKey
    {
        return VerificationKey::eddsa($kid, self::decode($base64PublicKey));
    }


    private static function decode(#[SensitiveParameter] string $base64): string
    {
        $bytes = base64_decode($base64, true);

        if ($bytes === false) {
            throw new InvalidKeyException('Key is not valid base64.');
        }

        return $bytes;
    }
}
