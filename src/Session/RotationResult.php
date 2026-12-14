<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

/** Result of SessionStoreInterface::rotate(). The record field is set only for alreadyRotated(). */
final readonly class RotationResult
{
    public static function rotated(): self
    {
        return new self(RotationStatus::Rotated);
    }

    public static function notFound(): self
    {
        return new self(RotationStatus::NotFound);
    }

    public static function sessionRevoked(): self
    {
        return new self(RotationStatus::SessionRevoked);
    }

    public static function alreadyRotated(RefreshTokenRecord $record): self
    {
        return new self(RotationStatus::AlreadyRotated, $record);
    }

    public static function expired(): self
    {
        return new self(RotationStatus::Expired);
    }


    private function __construct(
        public RotationStatus      $status,
        public ?RefreshTokenRecord $record = null,
    ) {}
}
