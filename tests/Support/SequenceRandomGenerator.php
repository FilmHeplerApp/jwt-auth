<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Support;

use FilmHelper\JwtAuth\Random\RandomGeneratorInterface;

final class SequenceRandomGenerator implements RandomGeneratorInterface
{
    private int $sequence = 0;


    public function bytes(int $length): string
    {
        return str_pad(pack('N', ++$this->sequence), $length, "\0", STR_PAD_LEFT);
    }
}
