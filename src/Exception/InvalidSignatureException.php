<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class InvalidSignatureException extends TokenException
{
    public function reason(): string
    {
        return 'invalid_signature';
    }
}
