<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Token;

use FilmHelper\JwtAuth\Exception\InvalidConfigurationException;
use FilmHelper\JwtAuth\Token\TokenServiceConfig;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class TokenServiceConfigTest extends TestCase
{
    #[Test]
    #[TestWith([['issuer' => '']])]
    #[TestWith([['audience' => '']])]
    #[TestWith([['accessTtlSeconds' => 59]])]
    #[TestWith([['accessTtlSeconds' => 3601]])]
    #[TestWith([['refreshTtlSeconds' => 3599]])]
    #[TestWith([['refreshTtlSeconds' => 31_536_001, 'sessionAbsoluteTtlSeconds' => 31_536_001]])]
    #[TestWith([['sessionAbsoluteTtlSeconds' => 2_591_999]])]
    #[TestWith([['leewaySeconds' => -1]])]
    #[TestWith([['leewaySeconds' => 301]])]
    #[TestWith([['reuseGraceSeconds' => -1]])]
    #[TestWith([['reuseGraceSeconds' => 61]])]
    #[TestWith([['allowedAlgorithms' => []]])]
    #[TestWith([['allowedAlgorithms' => ['none']]])]
    #[TestWith([['maxTokenLength' => 511]])]
    #[TestWith([['maxTokenLength' => 16385]])]
    public function rejects_invalid_value(array $values): void
    {
        $this->expectException(InvalidConfigurationException::class);

        new TokenServiceConfig(...['issuer' => 'api', 'audience' => 'mobile', ...$values]);
    }

    #[Test]
    public function accepts_boundary_values(): void
    {
        $min = new TokenServiceConfig('api', 'mobile', 60, 3600, 3600, 0, 0, ['HS256'], 512);
        $max = new TokenServiceConfig('api', 'mobile', 3600, 31_536_000, 31_536_000, 300, 60, ['EdDSA', 'HS256', 'RS256'], 16384);

        self::assertSame(60, $min->accessTtlSeconds);
        self::assertSame(3600, $max->accessTtlSeconds);
    }
}
