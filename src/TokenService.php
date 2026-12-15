<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth;

use Closure;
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
     * @throws InvalidArgumentException empty subject, reserved claim name, invalid claim value, data that is not valid UTF-8 or access token longer than maxTokenLength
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
        $absoluteExpiresAt = self::plusSeconds($now, $this->config->sessionAbsoluteTtlSeconds);
        $session = new Session(
            id: $this->ulid->generate(),
            subject: $subject,
            createdAt: $now,
            lastUsedAt: $now,
            expiresAt: $this->refreshTokenExpiresAt($now, $absoluteExpiresAt),
            absoluteExpiresAt: $absoluteExpiresAt,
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
     * $customClaims returns the claims for the new access token. It is called only after the token secret
     * is verified, the session is found neither revoked nor expired and the token is neither rotated nor expired,
     * so it may load the user by $session->subject. An exception thrown from it leaves the refresh token unspent.
     * The store still has the final word: a concurrent refresh or logout that lands while the callback runs
     * is reported by rotate() and no pair is returned.
     *
     * @param  (Closure(Session): array<string, scalar|list<scalar>>)|null  $customClaims
     *
     * @throws InvalidRefreshTokenException
     * @throws RefreshTokenExpiredException
     * @throws RefreshTokenAlreadyRotatedException repeated within reuseGraceSeconds, the session stays active
     * @throws RefreshTokenReusedException repeated after reuseGraceSeconds, the session is revoked
     * @throws SessionExpiredException
     * @throws SessionRevokedException
     * @throws InvalidArgumentException invalid custom claims, data that is not valid UTF-8 or access token longer than maxTokenLength
     */
    public function refresh(#[SensitiveParameter] string $refreshToken, ?Closure $customClaims = null): TokenPair
    {
        $record = $this->resolveRefreshToken($refreshToken);
        $session = $this->sessions->findSession($record->sessionId) ?? throw new InvalidRefreshTokenException;
        $now = $this->clock->now();

        if ($now >= $session->absoluteExpiresAt) {
            throw new SessionExpiredException;
        }

        if ($session->revokedAt !== null) {
            throw new SessionRevokedException;
        }

        if ($record->rotatedAt !== null) {
            throw $this->handleReuse($record, $now);
        }

        if ($record->expiresAt <= $now) {
            throw new RefreshTokenExpiredException;
        }

        $newToken = RefreshToken::generate($session->id, $this->random);
        $newRecord = $this->createRecord($newToken, $session, $now);
        $pair = $this->createPair($newToken, $newRecord, $session, $customClaims === null ? [] : $customClaims($session), $now);
        $result = $this->sessions->rotate($record->tokenHash, $newRecord, $now);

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

    /** Revokes any session by id without checking its owner. For user requests use revokeSessionForSubject(). */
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

    /**
     * Revokes the session only if it belongs to $subject and is active.
     *
     * @return bool false if the session does not exist, belongs to another subject, or is already revoked or expired
     */
    public function revokeSessionForSubject(string $subject, string $sessionId, string $reason = 'logout'): bool
    {
        $session = $this->sessions->findSession($sessionId);
        $now = $this->clock->now();

        if ($session?->subject !== $subject || !$session->isActiveAt($now)) {
            return false;
        }

        $this->sessions->revokeSession($sessionId, $reason, $now);

        return true;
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


    /**
     * Finds the record of the presented token and makes sure its secret belongs to the session named in the token.
     *
     * @throws InvalidRefreshTokenException
     */
    private function resolveRefreshToken(#[SensitiveParameter] string $refreshToken): RefreshTokenRecord
    {
        $token = RefreshToken::parse($refreshToken);
        $record = $this->sessions->findRefreshToken($token->hash());

        if ($record === null || $record->sessionId !== $token->sessionId) {
            throw new InvalidRefreshTokenException;
        }

        return $record;
    }

    private function createRecord(RefreshToken $token, Session $session, DateTimeImmutable $now): RefreshTokenRecord
    {
        return new RefreshTokenRecord(
            id: $this->ulid->generate(),
            sessionId: $session->id,
            tokenHash: $token->hash(),
            issuedAt: $now,
            expiresAt: $this->refreshTokenExpiresAt($now, $session->absoluteExpiresAt),
        );
    }

    private function refreshTokenExpiresAt(DateTimeImmutable $now, DateTimeImmutable $absoluteExpiresAt): DateTimeImmutable
    {
        return min(self::plusSeconds($now, $this->config->refreshTtlSeconds), $absoluteExpiresAt);
    }

    /** @throws InvalidArgumentException invalid custom claims, subject or custom claims not encodable as JSON, or access token too long */
    private function createPair(
        RefreshToken       $refreshToken,
        RefreshTokenRecord $record,
        Session            $session,
        array              $customClaims,
        DateTimeImmutable  $now,
    ): TokenPair {
        $this->assertCustomClaims($customClaims);

        $issuedAt = $now->getTimestamp();
        $expiresAt = min($issuedAt + $this->config->accessTtlSeconds, $session->absoluteExpiresAt->getTimestamp());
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

        try {
            $accessToken = $this->encoder->encode($claims, $this->keys->signingKey());
        } catch (JsonException $exception) {
            throw new InvalidArgumentException('Subject and custom claims must be encodable as JSON: '.$exception->getMessage(), previous: $exception);
        }

        if (strlen($accessToken) > $this->config->maxTokenLength) {
            throw new InvalidArgumentException('Access token is longer than maxTokenLength, reduce custom claims.');
        }

        return new TokenPair(
            accessToken: $accessToken,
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
        if ($now < self::plusSeconds($record->rotatedAt, $this->config->reuseGraceSeconds)) {
            return new RefreshTokenAlreadyRotatedException;
        }

        $this->sessions->revokeSession($record->sessionId, 'reuse_detected', $now);

        return new RefreshTokenReusedException;
    }

    /**
     * The modifier is always "+N seconds" with an integer N, so modify() cannot throw DateMalformedStringException.
     *
     * @noinspection PhpUnhandledExceptionInspection
     */
    private static function plusSeconds(DateTimeImmutable $time, int $seconds): DateTimeImmutable
    {
        return $time->modify(sprintf('+%d seconds', $seconds));
    }
}
