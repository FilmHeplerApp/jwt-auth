<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Token;

use DateTimeImmutable;
use SensitiveParameter;

/** Token pair for the client. The refresh token is available only here: the store keeps its hash. */
final readonly class TokenPair
{
    public string $tokenType;


    public function __construct(
        #[SensitiveParameter]
        public string            $accessToken,
        public DateTimeImmutable $accessTokenExpiresAt,
        #[SensitiveParameter]
        public string            $refreshToken,
        public DateTimeImmutable $refreshTokenExpiresAt,
        public string            $sessionId,
    ) {
        $this->tokenType = 'Bearer';
    }

    public function __debugInfo(): array
    {
        return [
            'accessTokenExpiresAt' => $this->accessTokenExpiresAt,
            'refreshTokenExpiresAt' => $this->refreshTokenExpiresAt,
            'sessionId' => $this->sessionId,
            'tokenType' => $this->tokenType,
        ];
    }
}
