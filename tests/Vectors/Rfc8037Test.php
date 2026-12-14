<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Vectors;

use FilmHelper\JwtAuth\Algorithm\EdDsa;
use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class Rfc8037Test extends TestCase
{
    private const string PUBLIC_KEY = '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo';
    private const string SEED = 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A';
    private const string SIGNATURE = 'hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg';
    private const string SIGNING_INPUT = 'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc';


    #[Test]
    public function appendix_a4_signature(): void
    {
        $secretKey = sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair(Base64Url::decode(self::SEED)));
        $signature = (new EdDsa)->sign(self::SIGNING_INPUT, SigningKey::eddsa('rfc8037', $secretKey));
        $publicKey = VerificationKey::eddsa('rfc8037', Base64Url::decode(self::PUBLIC_KEY));

        self::assertSame(self::SIGNATURE, Base64Url::encode($signature));
        self::assertTrue((new EdDsa)->verify(self::SIGNING_INPUT, $signature, $publicKey));
    }
}
