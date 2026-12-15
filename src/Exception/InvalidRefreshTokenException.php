<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class InvalidRefreshTokenException extends TokenException
{
    public function reason(): string
    {
        return 'invalid_refresh_token';
    }
}
