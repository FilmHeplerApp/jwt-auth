<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Vectors;

use FilmHelper\JwtAuth\Algorithm\Hs256;
use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Key\VerificationKey;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class Rfc7515Test extends TestCase
{
    private const string KEY = 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow';
    private const string SIGNATURE = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    private const string SIGNING_INPUT = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';


    #[Test]
    public function appendix_a1_signature(): void
    {
        $key = VerificationKey::hs256('rfc7515', Base64Url::decode(self::KEY));
        $signature = Base64Url::decode(self::SIGNATURE);

        self::assertTrue((new Hs256)->verify(self::SIGNING_INPUT, $signature, $key));
        self::assertFalse((new Hs256)->verify(substr(self::SIGNING_INPUT, 0, -1).'R', $signature, $key));
    }
}
