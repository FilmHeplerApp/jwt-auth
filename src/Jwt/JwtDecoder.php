<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Jwt;

use FilmHelper\JwtAuth\Algorithm\AlgorithmRegistry;
use FilmHelper\JwtAuth\Clock\ClockInterface;
use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Encoding\Json;
use FilmHelper\JwtAuth\Exception\InvalidAudienceException;
use FilmHelper\JwtAuth\Exception\InvalidIssuerException;
use FilmHelper\JwtAuth\Exception\InvalidSignatureException;
use FilmHelper\JwtAuth\Exception\MalformedTokenException;
use FilmHelper\JwtAuth\Exception\MissingClaimException;
use FilmHelper\JwtAuth\Exception\TokenException;
use FilmHelper\JwtAuth\Exception\TokenExpiredException;
use FilmHelper\JwtAuth\Exception\TokenNotYetValidException;
use FilmHelper\JwtAuth\Exception\UnsupportedAlgorithmException;
use FilmHelper\JwtAuth\Exception\UnsupportedTokenHeaderException;
use FilmHelper\JwtAuth\Key\KeySet;
use SensitiveParameter;

final readonly class JwtDecoder
{
    private const array HEADER_FIELDS = ['alg', 'typ', 'kid'];

    private const array REQUIRED_CLAIMS = ['iss', 'aud', 'sub', 'iat', 'exp', 'jti'];


    public function __construct(
        private KeySet          $keys,
        private ClockInterface  $clock,
        private ValidationRules $rules,
    ) {}

    /**
     * Validates the token and returns its contents. The payload is parsed only after the signature is verified.
     *
     * @throws TokenException
     */
    public function decode(#[SensitiveParameter] string $token): VerifiedJwt
    {
        if (strlen($token) > $this->rules->maxTokenLength) {
            throw new MalformedTokenException('Token is too long.');
        }

        $parts = explode('.', $token);

        if (count($parts) !== 3) {
            throw new MalformedTokenException('Token must have three parts.');
        }

        [$encodedHeader, $encodedClaims, $encodedSignature] = $parts;

        $header = $this->decodeHeader($encodedHeader);
        $this->verifySignature($header, $encodedHeader.'.'.$encodedClaims, $encodedSignature);

        $claims = Json::decode(Base64Url::decode($encodedClaims));
        $this->assertClaimTypes($claims);
        $this->assertTime($claims);

        if ($claims['iss'] !== $this->rules->issuer) {
            throw new InvalidIssuerException;
        }

        if (!in_array($this->rules->audience, (array) $claims['aud'], true)) {
            throw new InvalidAudienceException;
        }

        return new VerifiedJwt($header, $claims);
    }


    private function decodeHeader(string $encodedHeader): array
    {
        $header = Json::decode(Base64Url::decode($encodedHeader));

        if (array_diff(array_keys($header), self::HEADER_FIELDS) !== []) {
            throw new UnsupportedTokenHeaderException;
        }

        if (($header['typ'] ?? null) !== 'JWT') {
            throw new MalformedTokenException('Header typ must be JWT.');
        }

        if (!in_array($header['alg'] ?? null, $this->rules->allowedAlgorithms, true)) {
            throw new UnsupportedAlgorithmException;
        }

        if (!is_string($header['kid'] ?? null)) {
            throw new MalformedTokenException('Header kid must be a string.');
        }

        return $header;
    }

    private function verifySignature(
        array                        $header,
        #[SensitiveParameter] string $signingInput,
        #[SensitiveParameter] string $encodedSignature,
    ): void {
        $key = $this->keys->verificationKey($header['kid']);

        if ($header['alg'] !== $key->algorithm()) {
            throw new UnsupportedAlgorithmException;
        }

        $signature = Base64Url::decode($encodedSignature);

        if (!AlgorithmRegistry::get($key->algorithm())->verify($signingInput, $signature, $key)) {
            throw new InvalidSignatureException;
        }
    }

    private function assertClaimTypes(array $claims): void
    {
        foreach (self::REQUIRED_CLAIMS as $name) {
            if (!array_key_exists($name, $claims)) {
                throw new MissingClaimException(sprintf('Claim "%s" is missing.', $name));
            }
        }

        foreach (['exp', 'iat', 'nbf'] as $name) {
            if (array_key_exists($name, $claims) && !is_int($claims[$name])) {
                throw new MalformedTokenException(sprintf('Claim "%s" must be an integer.', $name));
            }
        }

        foreach (['sub', 'jti', 'iss'] as $name) {
            if (!is_string($claims[$name]) || $claims[$name] === '') {
                throw new MalformedTokenException(sprintf('Claim "%s" must be a non-empty string.', $name));
            }
        }

        $audience = $claims['aud'];

        if (!is_string($audience) && !(is_array($audience) && array_is_list($audience) && array_all($audience, static fn (mixed $item): bool => is_string($item)))) {
            throw new MalformedTokenException('Claim "aud" must be a string or a list of strings.');
        }
    }

    private function assertTime(array $claims): void
    {
        $now = $this->clock->now()->getTimestamp();
        $leeway = $this->rules->leewaySeconds;

        if ($now >= $claims['exp'] + $leeway) {
            throw new TokenExpiredException;
        }

        if (($claims['nbf'] ?? $now) - $leeway > $now || $now < $claims['iat'] - $leeway) {
            throw new TokenNotYetValidException;
        }
    }
}
