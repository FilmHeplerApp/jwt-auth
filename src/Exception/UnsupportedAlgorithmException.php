<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class UnsupportedAlgorithmException extends TokenException
{
    public function reason(): string
    {
        return 'unsupported_algorithm';
    }
}
