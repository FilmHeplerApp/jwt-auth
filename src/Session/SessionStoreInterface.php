<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

use DateTimeImmutable;

/**
 * Store of sessions and refresh tokens, implemented by the application.
 *
 * The SessionStoreContractTests suite checks that an implementation follows the contract.
 */
interface SessionStoreInterface
{
    /** Atomically saves a new session and its first refresh token. */
    public function create(Session $session, RefreshTokenRecord $firstToken): void;

    /** Returns the session in any state, including revoked and expired. */
    public function findSession(string $sessionId): ?Session;

    /**
     * Returns the record in any state, including rotated and expired.
     *
     * @param  string  $tokenHash  SHA-256 of the token secret, 64 hex characters
     */
    public function findRefreshToken(string $tokenHash): ?RefreshTokenRecord;

    /**
     * Exchanges the old refresh token for a new one.
     *
     * Must be atomic: in one transaction, lock the token record and its session,
     * then check the conditions strictly in this order:
     *
     * 1. record not found: notFound();
     * 2. session revoked: sessionRevoked();
     * 3. token already rotated: alreadyRotated() with the found record;
     * 4. expiresAt <= $now: expired();
     * 5. otherwise set rotatedAt and replacedById, save $newToken and return rotated().
     *
     * In cases 1-4 nothing is changed.
     */
    public function rotate(
        string             $oldTokenHash,
        RefreshTokenRecord $newToken,
        DateTimeImmutable  $now,
    ): RotationResult;

    /**
     * Revokes the session. Does nothing for an unknown or already revoked session:
     * the first revocation time and reason are kept.
     */
    public function revokeSession(
        string            $sessionId,
        string            $reason,
        DateTimeImmutable $now,
    ): void;

    /**
     * Revokes all active sessions of the subject except $exceptSessionId.
     *
     * @return int number of sessions revoked by this call
     */
    public function revokeAllForSubject(
        string            $subject,
        string            $reason,
        DateTimeImmutable $now,
        ?string           $exceptSessionId = null,
    ): int;

    /**
     * Returns sessions that are not revoked and have not reached absoluteExpiresAt.
     *
     * @return list<Session>
     */
    public function listActiveSessions(string $subject, DateTimeImmutable $now): array;
}
