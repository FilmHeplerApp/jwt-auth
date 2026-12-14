<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Random;

/**
 * Source of random bytes for refresh tokens and ULIDs.
 *
 * In production the implementation must be cryptographically secure.
 */
interface RandomGeneratorInterface
{
    /**
     * Returns exactly $length random bytes.
     *
     * @param  positive-int  $length
     */
    public function bytes(int $length): string;
}
