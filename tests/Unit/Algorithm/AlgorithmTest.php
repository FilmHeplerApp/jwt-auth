<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Algorithm;

use FilmHelper\JwtAuth\Algorithm\AlgorithmRegistry;
use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use FilmHelper\JwtAuth\Exception\UnsupportedAlgorithmException;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SodiumException;

final class AlgorithmTest extends TestCase
{
    /**
     * @throws SodiumException
     */
    public static function keys(): iterable
    {
        $pair = sodium_crypto_sign_keypair();
        $rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($rsa, $pem);

        yield 'EdDSA' => [
            SigningKey::eddsa('k', sodium_crypto_sign_secretkey($pair)),
            VerificationKey::eddsa('k', sodium_crypto_sign_publickey($pair)),
        ];
        yield 'HS256' => [SigningKey::hs256('k', str_repeat('s', 32)), VerificationKey::hs256('k', str_repeat('s', 32))];
        yield 'RS256' => [SigningKey::rs256('k', $pem), VerificationKey::rs256('k', openssl_pkey_get_details($rsa)['key'])];
    }

    #[Test]
    #[DataProvider('keys')]
    public function signs_and_verifies(SigningKey $signingKey, VerificationKey $verificationKey): void
    {
        $algorithm = AlgorithmRegistry::get($signingKey->algorithm());
        $signature = $algorithm->sign('input', $signingKey);

        self::assertSame($signingKey->algorithm(), $algorithm->name());
        self::assertTrue($algorithm->verify('input', $signature, $verificationKey));
        self::assertFalse($algorithm->verify('other', $signature, $verificationKey));
        self::assertFalse($algorithm->verify('input', '', $verificationKey));
        self::assertFalse($algorithm->verify('input', strrev($signature), $verificationKey));
    }

    #[Test]
    public function rejects_key_of_another_algorithm(): void
    {
        $this->expectException(InvalidKeyException::class);

        AlgorithmRegistry::get('EdDSA')->sign('input', SigningKey::hs256('k', str_repeat('s', 32)));
    }

    #[Test]
    public function none_is_not_supported(): void
    {
        $this->expectException(UnsupportedAlgorithmException::class);

        AlgorithmRegistry::get('none');
    }
}
