<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class RefreshTokenAlreadyRotatedException extends TokenException
{
    public function reason(): string
    {
        return 'refresh_token_already_rotated';
    }
}
