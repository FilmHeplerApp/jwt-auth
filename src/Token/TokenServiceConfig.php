<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Token;

use FilmHelper\JwtAuth\Exception\InvalidConfigurationException;
use FilmHelper\JwtAuth\Jwt\ValidationRules;

final readonly class TokenServiceConfig
{
    public ValidationRules $validationRules;


    /**
     * @param  int  $accessTtlSeconds  from 60 to 3600
     * @param  int  $refreshTtlSeconds  from 3600 to 31 536 000
     * @param  int  $sessionAbsoluteTtlSeconds  not less than $refreshTtlSeconds
     * @param  int  $leewaySeconds  allowed clock skew, from 0 to 300
     * @param  int  $reuseGraceSeconds  how long a repeated refresh counts as a race rather than theft, from 0 to 60
     * @param  list<string>  $allowedAlgorithms  subset of AlgorithmRegistry::SUPPORTED
     * @param  int  $maxTokenLength  in bytes, from 512 to 16384
     *
     * @throws InvalidConfigurationException
     */
    public function __construct(
        public string $issuer,
        public string $audience,
        public int    $accessTtlSeconds = 900,
        public int    $refreshTtlSeconds = 2_592_000,
        public int    $sessionAbsoluteTtlSeconds = 7_776_000,
        public int    $leewaySeconds = 30,
        public int    $reuseGraceSeconds = 10,
        public array  $allowedAlgorithms = ['EdDSA'],
        public int    $maxTokenLength = 4096,
    ) {
        self::assertRange('accessTtlSeconds', $accessTtlSeconds, 60, 3600);
        self::assertRange('refreshTtlSeconds', $refreshTtlSeconds, 3600, 31_536_000);
        self::assertRange('reuseGraceSeconds', $reuseGraceSeconds, 0, 60);

        if ($sessionAbsoluteTtlSeconds < $refreshTtlSeconds) {
            throw new InvalidConfigurationException('sessionAbsoluteTtlSeconds must not be less than refreshTtlSeconds.');
        }

        $this->validationRules = new ValidationRules(
            $issuer,
            $audience,
            $leewaySeconds,
            $allowedAlgorithms,
            $maxTokenLength,
        );
    }


    private static function assertRange(
        string $field,
        int    $value,
        int    $min,
        int    $max,
    ): void {
        if ($value < $min || $value > $max) {
            throw new InvalidConfigurationException(sprintf('%s must be between %d and %d.', $field, $min, $max));
        }
    }
}
