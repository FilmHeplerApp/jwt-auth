<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth;

use DateTimeImmutable;
use FilmHelper\JwtAuth\Clock\ClockInterface;
use FilmHelper\JwtAuth\Exception\InvalidConfigurationException;
use FilmHelper\JwtAuth\Exception\InvalidRefreshTokenException;
use FilmHelper\JwtAuth\Exception\InvalidTokenTypeException;
use FilmHelper\JwtAuth\Exception\MalformedTokenException;
use FilmHelper\JwtAuth\Exception\MissingClaimException;
use FilmHelper\JwtAuth\Exception\RefreshTokenAlreadyRotatedException;
use FilmHelper\JwtAuth\Exception\RefreshTokenExpiredException;
use FilmHelper\JwtAuth\Exception\RefreshTokenReusedException;
use FilmHelper\JwtAuth\Exception\SessionExpiredException;
use FilmHelper\JwtAuth\Exception\SessionRevokedException;
use FilmHelper\JwtAuth\Exception\TokenException;
use FilmHelper\JwtAuth\Jwt\JwtDecoder;
use FilmHelper\JwtAuth\Jwt\JwtEncoder;
use FilmHelper\JwtAuth\Key\KeySet;
use FilmHelper\JwtAuth\Random\RandomGeneratorInterface;
use FilmHelper\JwtAuth\Random\Ulid;
use FilmHelper\JwtAuth\Session\RefreshTokenRecord;
use FilmHelper\JwtAuth\Session\RotationStatus;
use FilmHelper\JwtAuth\Session\Session;
use FilmHelper\JwtAuth\Session\SessionStateCheckerInterface;
use FilmHelper\JwtAuth\Session\SessionStoreInterface;
use FilmHelper\JwtAuth\Token\AccessTokenClaims;
use FilmHelper\JwtAuth\Token\RefreshToken;
use FilmHelper\JwtAuth\Token\TokenPair;
use FilmHelper\JwtAuth\Token\TokenServiceConfig;
use InvalidArgumentException;
use JsonException;
use SensitiveParameter;

/** Package entry point: issues, refreshes, validates and revokes tokens. */
final readonly class TokenService
{
    private const array RESERVED_CLAIMS = ['iss', 'aud', 'sub', 'sid', 'jti', 'typ', 'iat', 'nbf', 'exp'];


    private JwtEncoder $encoder;

    private JwtDecoder $decoder;

    private Ulid $ulid;


    /**
     * @param  ?SessionStateCheckerInterface  $sessionStateChecker  without it, an access token of a revoked session stays valid until it expires
     *
     * @throws InvalidConfigurationException the active key's algorithm is not allowed by the configuration
     */
    public function __construct(
        private TokenServiceConfig            $config,
        private KeySet                        $keys,
        private SessionStoreInterface         $sessions,
        private ?SessionStateCheckerInterface $sessionStateChecker,
        private ClockInterface                $clock,
        private RandomGeneratorInterface      $random,
    ) {
        if (!in_array($keys->signingKey()->algorithm(), $config->allowedAlgorithms, true)) {
            throw new InvalidConfigurationException('Active signing key algorithm is not allowed.');
        }

        $this->encoder = new JwtEncoder;
        $this->decoder = new JwtDecoder($keys, $clock, $config->validationRules);
        $this->ulid = new Ulid($clock, $random);
    }

    /**
     * Creates a new session and issues a token pair for it.
     *
     * @param  array<string, scalar|list<scalar>>  $customClaims
     * @param  array<string, string>  $sessionMetadata
     *
     * @throws InvalidArgumentException empty subject, reserved claim name or invalid claim value
     */
    public function issue(
        string $subject,
        array  $customClaims = [],
        array  $sessionMetadata = [],
    ): TokenPair {
        if ($subject === '') {
            throw new InvalidArgumentException('Subject must not be empty.');
        }

        $now = $this->clock->now();
        $session = new Session(
            id: $this->ulid->generate(),
            subject: $subject,
            createdAt: $now,
            absoluteExpiresAt: $now->modify(sprintf('+%d seconds', $this->config->sessionAbsoluteTtlSeconds)),
            metadata: $sessionMetadata,
        );
        $refreshToken = RefreshToken::generate($session->id, $this->random);
        $record = $this->createRecord($refreshToken, $session, $now);
        $pair = $this->createPair($refreshToken, $record, $session, $customClaims, $now);

        $this->sessions->create($session, $record);

        return $pair;
    }

    /**
     * Exchanges a one-time refresh token for a new pair.
     *
     * Do not call inside an outer database transaction: when a token is reused, the session is revoked
     * and an exception is thrown, so rolling back the transaction would undo the revocation.
     *
     * @param  array<string, scalar|list<scalar>>  $customClaims  passed again on every refresh
     *
     * @throws InvalidRefreshTokenException
     * @throws RefreshTokenExpiredException
     * @throws RefreshTokenAlreadyRotatedException repeated within reuseGraceSeconds, the session stays active
     * @throws RefreshTokenReusedException repeated after reuseGraceSeconds, the session is revoked
     * @throws SessionExpiredException
     * @throws SessionRevokedException
     * @throws InvalidArgumentException invalid $customClaims
     */
    public function refresh(#[SensitiveParameter] string $refreshToken, array $customClaims = []): TokenPair
    {
        $presentedToken = $this->resolveRefreshToken($refreshToken);
        $session = $this->sessions->findSession($presentedToken->sessionId) ?? throw new InvalidRefreshTokenException;
        $now = $this->clock->now();

        if ($now >= $session->absoluteExpiresAt) {
            throw new SessionExpiredException;
        }

        $newToken = RefreshToken::generate($session->id, $this->random);
        $newRecord = $this->createRecord($newToken, $session, $now);
        $pair = $this->createPair($newToken, $newRecord, $session, $customClaims, $now);
        $result = $this->sessions->rotate($presentedToken->hash(), $newRecord, $now);

        return match ($result->status) {
            RotationStatus::Rotated => $pair,
            RotationStatus::AlreadyRotated => throw $this->handleReuse($result->record, $now),
            RotationStatus::Expired => throw new RefreshTokenExpiredException,
            RotationStatus::SessionRevoked => throw new SessionRevokedException,
            RotationStatus::NotFound => throw new InvalidRefreshTokenException,
        };
    }

    /** @throws TokenException */
    public function validateAccessToken(#[SensitiveParameter] string $accessToken): AccessTokenClaims
    {
        $jwt = $this->decoder->decode($accessToken);

        if ($jwt->claim('typ') !== 'access') {
            throw new InvalidTokenTypeException;
        }

        $sessionId = $jwt->claim('sid') ?? throw new MissingClaimException('Claim "sid" is missing.');

        if (!is_string($sessionId) || $sessionId === '') {
            throw new MalformedTokenException('Claim "sid" must be a non-empty string.');
        }

        if ($this->sessionStateChecker?->isSessionActive($sessionId) === false) {
            throw new SessionRevokedException;
        }

        return new AccessTokenClaims(
            subject: $jwt->subject(),
            sessionId: $sessionId,
            jti: $jwt->jti(),
            issuedAt: $jwt->issuedAt(),
            expiresAt: $jwt->expiresAt(),
            custom: array_diff_key($jwt->claims, array_flip(self::RESERVED_CLAIMS)),
        );
    }

    public function revokeSession(string $sessionId, string $reason = 'logout'): void
    {
        $this->sessions->revokeSession($sessionId, $reason, $this->clock->now());
    }

    /**
     * Revokes the session only if the token secret actually belongs to it.
     *
     * @throws InvalidRefreshTokenException
     */
    public function revokeSessionByRefreshToken(#[SensitiveParameter] string $refreshToken, string $reason = 'logout'): void
    {
        $this->revokeSession($this->resolveRefreshToken($refreshToken)->sessionId, $reason);
    }

    /** @return int number of revoked sessions */
    public function revokeAllSessions(string $subject, string $reason = 'logout_all', ?string $exceptSessionId = null): int
    {
        return $this->sessions->revokeAllForSubject($subject, $reason, $this->clock->now(), $exceptSessionId);
    }

    /** @return list<Session> */
    public function listActiveSessions(string $subject): array
    {
        return $this->sessions->listActiveSessions($subject, $this->clock->now());
    }


    private function resolveRefreshToken(#[SensitiveParameter] string $refreshToken): RefreshToken
    {
        $token = RefreshToken::parse($refreshToken);
        $record = $this->sessions->findRefreshToken($token->hash());

        if ($record?->sessionId !== $token->sessionId) {
            throw new InvalidRefreshTokenException;
        }

        return $token;
    }

    private function createRecord(RefreshToken $token, Session $session, DateTimeImmutable $now): RefreshTokenRecord
    {
        return new RefreshTokenRecord(
            id: $this->ulid->generate(),
            sessionId: $session->id,
            tokenHash: $token->hash(),
            issuedAt: $now,
            expiresAt: min($now->modify(sprintf('+%d seconds', $this->config->refreshTtlSeconds)), $session->absoluteExpiresAt),
        );
    }

    /**
     * @throws JsonException
     */
    private function createPair(
        RefreshToken       $refreshToken,
        RefreshTokenRecord $record,
        Session            $session,
        array              $customClaims,
        DateTimeImmutable  $now,
    ): TokenPair {
        $this->assertCustomClaims($customClaims);

        $issuedAt = $now->getTimestamp();
        $expiresAt = $issuedAt + $this->config->accessTtlSeconds;
        $claims = [
            'iss' => $this->config->issuer,
            'aud' => $this->config->audience,
            'sub' => $session->subject,
            'sid' => $session->id,
            'jti' => $this->ulid->generate(),
            'typ' => 'access',
            'iat' => $issuedAt,
            'nbf' => $issuedAt,
            'exp' => $expiresAt,
            ...$customClaims,
        ];

        return new TokenPair(
            accessToken: $this->encoder->encode($claims, $this->keys->signingKey()),
            accessTokenExpiresAt: DateTimeImmutable::createFromTimestamp($expiresAt),
            refreshToken: $refreshToken->toString(),
            refreshTokenExpiresAt: $record->expiresAt,
            sessionId: $session->id,
        );
    }

    private function assertCustomClaims(array $customClaims): void
    {
        foreach ($customClaims as $name => $value) {
            if (!is_string($name) || in_array($name, self::RESERVED_CLAIMS, true)) {
                throw new InvalidArgumentException(sprintf('Custom claim name "%s" is not allowed.', $name));
            }

            if (!is_scalar($value) && !(is_array($value) && array_is_list($value) && array_all($value, static fn (mixed $item): bool => is_scalar($item)))) {
                throw new InvalidArgumentException(sprintf('Custom claim "%s" must be a scalar or a list of scalars.', $name));
            }
        }
    }

    private function handleReuse(RefreshTokenRecord $record, DateTimeImmutable $now): TokenException
    {
        if ($now < $record->rotatedAt->modify(sprintf('+%d seconds', $this->config->reuseGraceSeconds))) {
            return new RefreshTokenAlreadyRotatedException;
        }

        $this->sessions->revokeSession($record->sessionId, 'reuse_detected', $now);

        return new RefreshTokenReusedException;
    }
}
