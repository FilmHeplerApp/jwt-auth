<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class UnknownKeyException extends TokenException
{
    public function reason(): string
    {
        return 'unknown_key';
    }
}
