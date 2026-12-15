<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Random;

use Random\RandomException;

final readonly class SecureRandomGenerator implements RandomGeneratorInterface
{
    /**
     * @throws RandomException
     */
    public function bytes(int $length): string
    {
        return random_bytes($length);
    }
}
