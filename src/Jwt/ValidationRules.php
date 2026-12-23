<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Jwt;

use FilmHelper\JwtAuth\Algorithm\AlgorithmRegistry;
use FilmHelper\JwtAuth\Exception\InvalidConfigurationException;

final readonly class ValidationRules
{
    /**
     * @param  list<string>  $allowedAlgorithms
     *
     * @throws InvalidConfigurationException
     */
    public function __construct(
        public string $issuer,
        public string $audience,
        public int    $leewaySeconds = 30,
        public array  $allowedAlgorithms = ['EdDSA'],
        public int    $maxTokenLength = 4096,
    ) {
        if ($issuer === '' || $audience === '') {
            throw new InvalidConfigurationException('Issuer and audience must not be empty.');
        }

        if ($leewaySeconds < 0 || $leewaySeconds > 300) {
            throw new InvalidConfigurationException('LeewaySeconds must be between 0 and 300.');
        }

        if ($allowedAlgorithms === [] || array_diff($allowedAlgorithms, AlgorithmRegistry::SUPPORTED) !== []) {
            throw new InvalidConfigurationException('AllowedAlgorithms must be a non-empty list of supported algorithms.');
        }

        if ($maxTokenLength < 512 || $maxTokenLength > 16384) {
            throw new InvalidConfigurationException('MaxTokenLength must be between 512 and 16384.');
        }
    }
}
