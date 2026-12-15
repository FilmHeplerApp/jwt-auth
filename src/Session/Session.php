<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

use DateTimeImmutable;

/** Session of one device: a chain of refresh tokens replacing each other. */
final readonly class Session
{
    /**
     * @param  DateTimeImmutable  $lastUsedAt  when the session was created or last refreshed
     * @param  DateTimeImmutable  $expiresAt  expiry of the current refresh token: after it the session can no longer be refreshed
     * @param  DateTimeImmutable  $absoluteExpiresAt  hard session lifetime limit, never later than any $expiresAt
     * @param  array<string, string>  $metadata  arbitrary application data about the device
     */
    public function __construct(
        public string             $id,
        public string             $subject,
        public DateTimeImmutable  $createdAt,
        public DateTimeImmutable  $lastUsedAt,
        public DateTimeImmutable  $expiresAt,
        public DateTimeImmutable  $absoluteExpiresAt,
        public ?DateTimeImmutable $revokedAt = null,
        public ?string            $revokeReason = null,
        public array              $metadata = [],
    ) {}


    /** Not revoked and its current refresh token has not expired. */
    public function isActiveAt(DateTimeImmutable $now): bool
    {
        return $this->revokedAt === null && $this->expiresAt > $now;
    }
}
