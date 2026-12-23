<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

final class InvalidAudienceException extends TokenException
{
    public function reason(): string
    {
        return 'invalid_audience';
    }
}
