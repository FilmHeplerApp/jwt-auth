<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class MissingClaimException extends TokenException
{
    public function reason(): string
    {
        return 'missing_claim';
    }
}
