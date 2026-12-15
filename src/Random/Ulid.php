<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Random;

use FilmHelper\JwtAuth\Clock\ClockInterface;

final readonly class Ulid
{
    private const string ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';


    public function __construct(
        private ClockInterface           $clock,
        private RandomGeneratorInterface $random,
    ) {}

    public function generate(): string
    {
        $milliseconds = (int) $this->clock->now()->format('Uv');
        $ulid = self::encode($milliseconds, 10);

        foreach (str_split($this->random->bytes(10), 5) as $chunk) {
            $ulid .= self::encode((int) hexdec(bin2hex($chunk)), 8);
        }

        return $ulid;
    }


    private static function encode(int $value, int $length): string
    {
        $encoded = '';

        for ($position = 0; $position < $length; $position++) {
            $encoded = self::ALPHABET[$value & 31].$encoded;
            $value >>= 5;
        }

        return $encoded;
    }
}
