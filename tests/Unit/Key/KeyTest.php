<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Key;

use Closure;
use FilmHelper\JwtAuth\Exception\InvalidKeyException;
use FilmHelper\JwtAuth\Exception\UnknownKeyException;
use FilmHelper\JwtAuth\Key\KeyLoader;
use FilmHelper\JwtAuth\Key\KeySet;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class KeyTest extends TestCase
{
    private const string SECRET = 'top-secret-material-top-secret-material';


    public static function invalidKeys(): iterable
    {
        $weakRsa = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_pkey_export($weakRsa, $weakPem);

        yield 'empty kid' => [static fn () => SigningKey::hs256('', self::SECRET)];
        yield 'kid with forbidden character' => [static fn () => SigningKey::hs256('a b', self::SECRET)];
        yield 'kid with trailing newline' => [static fn () => SigningKey::hs256("a\n", self::SECRET)];
        yield 'long kid' => [static fn () => SigningKey::hs256(str_repeat('a', 65), self::SECRET)];
        yield 'short hmac secret' => [static fn () => VerificationKey::hs256('k', str_repeat('s', 31))];
        yield 'eddsa secret length' => [static fn () => SigningKey::eddsa('k', str_repeat('s', 32))];
        yield 'eddsa public length' => [static fn () => VerificationKey::eddsa('k', str_repeat('s', 64))];
        yield 'weak rsa private' => [static fn () => SigningKey::rs256('k', $weakPem)];
        yield 'weak rsa public' => [static fn () => VerificationKey::rs256('k', openssl_pkey_get_details($weakRsa)['key'])];
        yield 'not rsa' => [static fn () => VerificationKey::rs256('k', openssl_pkey_get_details($ec)['key'])];
        yield 'broken pem' => [static fn () => SigningKey::rs256('k', '-----BEGIN PRIVATE KEY-----')];
        yield 'file path' => [static fn () => SigningKey::rs256('k', 'file:///etc/passwd')];
        yield 'broken base64' => [static fn () => KeyLoader::eddsaFromBase64('k', '***')];
    }

    #[Test]
    #[DataProvider('invalidKeys')]
    public function rejects_invalid_key(Closure $create): void
    {
        $this->expectException(InvalidKeyException::class);

        $create();
    }

    #[Test]
    public function loads_eddsa_keys_from_base64(): void
    {
        $pair = sodium_crypto_sign_keypair();
        $signingKey = KeyLoader::eddsaFromBase64('k', base64_encode(sodium_crypto_sign_secretkey($pair)));
        $verificationKey = KeyLoader::eddsaPublicFromBase64('k', base64_encode(sodium_crypto_sign_publickey($pair)));

        self::assertSame(sodium_crypto_sign_secretkey($pair), $signingKey->material());
        self::assertSame(sodium_crypto_sign_publickey($pair), $verificationKey->material());
    }

    #[Test]
    public function dumps_do_not_contain_key_material(): void
    {
        $signingKey = SigningKey::hs256('k', self::SECRET);
        $verificationKey = VerificationKey::hs256('k', self::SECRET);
        $keySet = new KeySet($signingKey, $verificationKey);

        self::assertSame(['kid' => 'k', 'algorithm' => 'HS256'], $signingKey->__debugInfo());
        self::assertSame(['kid' => 'k', 'algorithm' => 'HS256'], $verificationKey->__debugInfo());

        ob_start();
        var_dump($keySet, (array) $signingKey, (array) $verificationKey);
        $dump = ob_get_clean().print_r($keySet, true).var_export($keySet, true).json_encode($keySet);

        self::assertStringNotContainsString(self::SECRET, $dump);
    }

    #[Test]
    public function signing_key_cannot_be_serialized(): void
    {
        $this->expectException(LogicException::class);

        serialize(SigningKey::hs256('k', self::SECRET));
    }

    #[Test]
    public function verification_key_cannot_be_serialized(): void
    {
        $this->expectException(LogicException::class);

        serialize(VerificationKey::hs256('k', self::SECRET));
    }

    #[Test]
    public function key_set_returns_keys_by_id(): void
    {
        $signingKey = SigningKey::hs256('2', self::SECRET);
        $previous = VerificationKey::hs256('1', self::SECRET);
        $keySet = new KeySet($signingKey, VerificationKey::hs256('2', self::SECRET), $previous);

        self::assertSame($signingKey, $keySet->signingKey());
        self::assertSame($previous, $keySet->verificationKey('1'));

        $this->expectException(UnknownKeyException::class);
        $keySet->verificationKey('3');
    }

    #[Test]
    public function key_set_requires_matching_verification_key(): void
    {
        $this->expectException(InvalidKeyException::class);

        new KeySet(SigningKey::hs256('k', self::SECRET), VerificationKey::hs256('other', self::SECRET));
    }

    #[Test]
    public function key_set_requires_same_algorithm(): void
    {
        $this->expectException(InvalidKeyException::class);

        new KeySet(SigningKey::hs256('k', self::SECRET), VerificationKey::eddsa('k', str_repeat('p', 32)));
    }

    #[Test]
    public function key_set_rejects_keys_that_are_not_a_pair(): void
    {
        $signing = SigningKey::eddsa('k', sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair()));
        $foreign = VerificationKey::eddsa('k', sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('Active signing key does not match its verification key.');

        new KeySet($signing, $foreign);
    }

    #[Test]
    public function key_set_rejects_duplicate_ids(): void
    {
        $key = VerificationKey::hs256('k', self::SECRET);

        $this->expectException(InvalidKeyException::class);

        new KeySet(SigningKey::hs256('k', self::SECRET), $key, $key);
    }
}
