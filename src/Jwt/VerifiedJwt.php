<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Jwt;

use DateTimeImmutable;

/** JWT that has passed all JwtDecoder checks. */
final readonly class VerifiedJwt
{
    /**
     * @param  array<string, string>  $header
     * @param  array<string, mixed>  $claims
     */
    public function __construct(
        public array $header,
        public array $claims,
    ) {}

    public function subject(): string
    {
        return $this->claims['sub'];
    }

    public function jti(): string
    {
        return $this->claims['jti'];
    }

    public function issuedAt(): DateTimeImmutable
    {
        return DateTimeImmutable::createFromTimestamp($this->claims['iat']);
    }

    public function expiresAt(): DateTimeImmutable
    {
        return DateTimeImmutable::createFromTimestamp($this->claims['exp']);
    }

    /** Returns null if the claim is absent. */
    public function claim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }
}
