<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

use DateTimeImmutable;

/** Session of one device: a chain of refresh tokens replacing each other. */
final readonly class Session
{
    /**
     * @param  DateTimeImmutable  $absoluteExpiresAt  hard session lifetime limit, after which refresh no longer works
     * @param  array<string, string>  $metadata  arbitrary application data about the device
     */
    public function __construct(
        public string             $id,
        public string             $subject,
        public DateTimeImmutable  $createdAt,
        public DateTimeImmutable  $absoluteExpiresAt,
        public ?DateTimeImmutable $revokedAt = null,
        public ?string            $revokeReason = null,
        public array              $metadata = [],
    ) {}
}
