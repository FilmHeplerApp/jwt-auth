<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class TokenNotYetValidException extends TokenException
{
    public function reason(): string
    {
        return 'not_yet_valid';
    }
}
