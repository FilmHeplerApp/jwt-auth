<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class UnsupportedTokenHeaderException extends TokenException
{
    public function reason(): string
    {
        return 'unsupported_header';
    }
}
