<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Token;

use DateTimeImmutable;

/** Contents of a validated access token. */
final readonly class AccessTokenClaims
{
    /** @param array<string, scalar|list<scalar>> $custom claims added by the application */
    public function __construct(
        public string            $subject,
        public string            $sessionId,
        public string            $jti,
        public DateTimeImmutable $issuedAt,
        public DateTimeImmutable $expiresAt,
        public array             $custom,
    ) {}
}
