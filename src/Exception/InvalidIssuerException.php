<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class InvalidIssuerException extends TokenException
{
    public function reason(): string
    {
        return 'invalid_issuer';
    }
}
