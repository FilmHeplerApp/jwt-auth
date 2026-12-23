<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class TokenExpiredException extends TokenException
{
    public function reason(): string
    {
        return 'expired';
    }
}
