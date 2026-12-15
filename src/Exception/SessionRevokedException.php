<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class SessionRevokedException extends TokenException
{
    public function reason(): string
    {
        return 'session_revoked';
    }
}
