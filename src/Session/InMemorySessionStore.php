<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

use DateTimeImmutable;

final class InMemorySessionStore implements SessionStateCheckerInterface, SessionStoreInterface
{
    /** @var array<string, Session> */
    private array $sessions = [];

    /** @var array<string, RefreshTokenRecord> */
    private array $tokens = [];


    public function create(Session $session, RefreshTokenRecord $firstToken): void
    {
        $this->sessions[$session->id] = $session;
        $this->tokens[$firstToken->tokenHash] = $firstToken;
    }

    public function findSession(string $sessionId): ?Session
    {
        return $this->sessions[$sessionId] ?? null;
    }

    public function findRefreshToken(string $tokenHash): ?RefreshTokenRecord
    {
        return $this->tokens[$tokenHash] ?? null;
    }

    public function rotate(
        string             $oldTokenHash,
        RefreshTokenRecord $newToken,
        DateTimeImmutable  $now,
    ): RotationResult {
        $record = $this->findRefreshToken($oldTokenHash);

        if ($record === null) {
            return RotationResult::notFound();
        }

        if (!$this->isSessionActive($record->sessionId)) {
            return RotationResult::sessionRevoked();
        }

        if ($record->rotatedAt !== null) {
            return RotationResult::alreadyRotated($record);
        }

        if ($record->expiresAt <= $now) {
            return RotationResult::expired();
        }

        $this->tokens[$oldTokenHash] = new RefreshTokenRecord(
            id: $record->id,
            sessionId: $record->sessionId,
            tokenHash: $record->tokenHash,
            issuedAt: $record->issuedAt,
            expiresAt: $record->expiresAt,
            rotatedAt: $now,
            replacedById: $newToken->id,
        );
        $this->tokens[$newToken->tokenHash] = $newToken;
        $this->sessions[$record->sessionId] = $this->updateSession(
            $this->sessions[$record->sessionId],
            lastUsedAt: $now,
            expiresAt: $newToken->expiresAt,
        );

        return RotationResult::rotated();
    }

    public function revokeSession(string $sessionId, string $reason, DateTimeImmutable $now): void
    {
        if (!$this->isSessionActive($sessionId)) {
            return;
        }

        $this->sessions[$sessionId] = $this->updateSession(
            session: $this->sessions[$sessionId],
            revokedAt: $now,
            revokeReason: $reason,
        );
    }

    public function revokeAllForSubject(
        string            $subject,
        string            $reason,
        DateTimeImmutable $now,
        ?string           $exceptSessionId = null,
    ): int {
        $revoked = 0;

        foreach ($this->sessions as $session) {
            if ($session->subject === $subject && $session->id !== $exceptSessionId && $session->isActiveAt($now)) {
                $this->revokeSession($session->id, $reason, $now);
                $revoked++;
            }
        }

        return $revoked;
    }

    public function listActiveSessions(string $subject, DateTimeImmutable $now): array
    {
        return array_values(array_filter(
            $this->sessions,
            static fn (Session $session): bool => $session->subject === $subject && $session->isActiveAt($now),
        ));
    }

    public function isSessionActive(string $sessionId): bool
    {
        $session = $this->findSession($sessionId);

        return $session !== null && $session->revokedAt === null;
    }


    private function updateSession(
        Session            $session,
        ?DateTimeImmutable $lastUsedAt = null,
        ?DateTimeImmutable $expiresAt = null,
        ?DateTimeImmutable $revokedAt = null,
        ?string            $revokeReason = null,
    ): Session {
        return new Session(
            id: $session->id,
            subject: $session->subject,
            createdAt: $session->createdAt,
            lastUsedAt: $lastUsedAt ?? $session->lastUsedAt,
            expiresAt: $expiresAt ?? $session->expiresAt,
            absoluteExpiresAt: $session->absoluteExpiresAt,
            revokedAt: $revokedAt ?? $session->revokedAt,
            revokeReason: $revokeReason ?? $session->revokeReason,
            metadata: $session->metadata,
        );
    }
}
