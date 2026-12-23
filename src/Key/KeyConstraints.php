<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Key;

use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use OpenSSLAsymmetricKey;
use SensitiveParameter;

final class KeyConstraints
{
    private const int MIN_HMAC_SECRET_BYTES = 32;
    private const int MIN_RSA_BITS = 2048;


    public static function assertKid(string $kid): void
    {
        if (preg_match('/\A[A-Za-z0-9._-]{1,64}\z/', $kid) !== 1) {
            throw new InvalidKeyException('Key id must match [A-Za-z0-9._-]{1,64}.');
        }
    }

    public static function assertAlgorithm(SigningKey|VerificationKey $key, string $algorithm): void
    {
        if ($key->algorithm() !== $algorithm) {
            throw new InvalidKeyException('Key belongs to another algorithm.');
        }
    }

    public static function assertLength(#[SensitiveParameter] string $bytes, int $expected): void
    {
        if (strlen($bytes) !== $expected) {
            throw new InvalidKeyException(sprintf('Ed25519 key must be exactly %d bytes.', $expected));
        }
    }

    public static function assertHmacSecret(#[SensitiveParameter] string $secret): void
    {
        if (strlen($secret) < self::MIN_HMAC_SECRET_BYTES) {
            throw new InvalidKeyException(sprintf('HS256 secret must be at least %d bytes.', self::MIN_HMAC_SECRET_BYTES));
        }
    }

    public static function assertPem(#[SensitiveParameter] string $pem): void
    {
        if (!str_starts_with($pem, '-----BEGIN ')) {
            throw new InvalidKeyException('RS256 key must be a PEM string.');
        }
    }

    public static function assertRsa(OpenSSLAsymmetricKey|false $key): void
    {
        $details = $key === false ? false : openssl_pkey_get_details($key);

        if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < self::MIN_RSA_BITS) {
            throw new InvalidKeyException(sprintf('RS256 requires a valid RSA key of at least %d bits.', self::MIN_RSA_BITS));
        }
    }
}
