<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Token;

use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Token\RefreshToken;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class RefreshTokenTest extends TestCase
{
    #[Test]
    public function dump_hides_secret(): void
    {
        $sessionId = '01KCF8Y9Q3M7ZK1V5X2N4R6T8W';
        $secret = Base64Url::encode(random_bytes(32));
        $token = RefreshToken::parse('rt1.'.$sessionId.'.'.$secret);

        ob_start();
        var_dump($token);
        $dump = ob_get_clean().print_r($token, true);

        self::assertStringContainsString($sessionId, $dump);
        self::assertStringNotContainsString($secret, $dump);
    }
}
