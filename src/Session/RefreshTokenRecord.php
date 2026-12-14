<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

use DateTimeImmutable;

/** Refresh token record. Holds only the hash of the secret, never the token itself. */
final readonly class RefreshTokenRecord
{
    /**
     * @param  ?DateTimeImmutable  $rotatedAt  when the token was exchanged for a new one
     * @param  ?string  $replacedById  id of the new token's record
     */
    public function __construct(
        public string             $id,
        public string             $sessionId,
        public string             $tokenHash,
        public DateTimeImmutable  $issuedAt,
        public DateTimeImmutable  $expiresAt,
        public ?DateTimeImmutable $rotatedAt = null,
        public ?string            $replacedById = null,
    ) {}
}
