<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Token;

use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Exception\InvalidRefreshTokenException;
use FilmHelper\JwtAuth\Random\RandomGeneratorInterface;
use SensitiveParameter;

/** Refresh token in the `rt1.<sessionId>.<secret>` format. */
final readonly class RefreshToken
{
    private const string PATTERN = '/\Art1\.([0-9A-HJKMNP-TV-Z]{26})\.([A-Za-z0-9\-_]{43})\z/';


    public static function generate(string $sessionId, RandomGeneratorInterface $random): self
    {
        return new self($sessionId, Base64Url::encode($random->bytes(32)));
    }

    /**
     * Checks the format only. It does not prove that the token is genuine.
     *
     * @throws InvalidRefreshTokenException
     */
    public static function parse(#[SensitiveParameter] string $token): self
    {
        if (preg_match(self::PATTERN, $token, $matches) !== 1) {
            throw new InvalidRefreshTokenException;
        }

        return new self($matches[1], $matches[2]);
    }

    /** SHA-256 of the secret: the form in which the token is kept in the store. */
    public function hash(): string
    {
        return hash('sha256', $this->secret);
    }

    public function toString(): string
    {
        return 'rt1.'.$this->sessionId.'.'.$this->secret;
    }

    public function __debugInfo(): array
    {
        return ['sessionId' => $this->sessionId];
    }


    private function __construct(
        public string  $sessionId,
        #[SensitiveParameter]
        private string $secret,
    ) {}
}
