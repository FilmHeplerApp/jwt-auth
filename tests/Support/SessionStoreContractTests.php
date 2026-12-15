<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Support;

use DateTimeImmutable;
use FilmHelper\JwtAuth\Session\RefreshTokenRecord;
use FilmHelper\JwtAuth\Session\RotationStatus;
use FilmHelper\JwtAuth\Session\Session;
use FilmHelper\JwtAuth\Session\SessionStoreInterface;
use PHPUnit\Framework\Attributes\Test;

trait SessionStoreContractTests
{
    #[Test]
    public function create_persists_session_and_first_token(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');

        $found = $store->findSession($session->id);
        $token = $store->findRefreshToken(hash('sha256', 'A1'));

        self::assertSame($session->subject, $found?->subject);
        self::assertSame($session->metadata, $found->metadata);
        self::assertNull($found->revokedAt);
        self::assertSame($session->lastUsedAt->getTimestamp(), $found->lastUsedAt->getTimestamp());
        self::assertSame($session->expiresAt->getTimestamp(), $found->expiresAt->getTimestamp());
        self::assertSame($session->absoluteExpiresAt->getTimestamp(), $found->absoluteExpiresAt->getTimestamp());
        self::assertSame($session->id, $token?->sessionId);
        self::assertSame(hash('sha256', 'A1'), $token->tokenHash);
        self::assertNull($token->rotatedAt);
    }

    #[Test]
    public function unknown_session_and_token_are_not_found(): void
    {
        $store = $this->createStore();

        self::assertNull($store->findSession($this->id('Z')));
        self::assertNull($store->findRefreshToken(hash('sha256', 'unknown')));
    }

    #[Test]
    public function rotate_marks_old_token_stores_new_one_and_extends_session(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');
        $rotatedAt = $this->now()->modify('+30 minutes');
        $newToken = $this->record($session->id, 'A2', $this->now()->modify('+3 hours'));

        $result = $store->rotate(hash('sha256', 'A1'), $newToken, $rotatedAt);
        $old = $store->findRefreshToken(hash('sha256', 'A1'));
        $found = $store->findSession($session->id);

        self::assertSame(RotationStatus::Rotated, $result->status);
        self::assertSame($rotatedAt->getTimestamp(), $old?->rotatedAt?->getTimestamp());
        self::assertSame($newToken->id, $old->replacedById);
        self::assertSame($newToken->id, $store->findRefreshToken($newToken->tokenHash)?->id);
        self::assertSame($rotatedAt->getTimestamp(), $found?->lastUsedAt->getTimestamp());
        self::assertSame($newToken->expiresAt->getTimestamp(), $found->expiresAt->getTimestamp());
        self::assertSame($session->createdAt->getTimestamp(), $found->createdAt->getTimestamp());
        self::assertSame($session->absoluteExpiresAt->getTimestamp(), $found->absoluteExpiresAt->getTimestamp());
    }

    #[Test]
    public function rotate_unknown_token_changes_nothing(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');

        $result = $store->rotate(hash('sha256', 'unknown'), $this->record($session->id, 'A2'), $this->now());

        self::assertSame(RotationStatus::NotFound, $result->status);
        self::assertNull($store->findRefreshToken(hash('sha256', 'A2')));
    }

    #[Test]
    public function rotate_in_revoked_session_changes_nothing(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');
        $store->revokeSession($session->id, 'logout', $this->now());

        $result = $store->rotate(hash('sha256', 'A1'), $this->record($session->id, 'A2'), $this->now());

        self::assertSame(RotationStatus::SessionRevoked, $result->status);
        self::assertNull($store->findRefreshToken(hash('sha256', 'A1'))?->rotatedAt);
        self::assertNull($store->findRefreshToken(hash('sha256', 'A2')));
    }

    #[Test]
    public function rotate_reports_revoked_session_before_rotated_or_expired_token(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');
        $store->rotate(hash('sha256', 'A1'), $this->record($session->id, 'A2'), $this->now());
        $store->revokeSession($session->id, 'logout', $this->now());
        $later = $this->now()->modify('+2 hours');

        self::assertSame(RotationStatus::SessionRevoked, $store->rotate(hash('sha256', 'A1'), $this->record($session->id, 'A3'), $this->now())->status);
        self::assertSame(RotationStatus::SessionRevoked, $store->rotate(hash('sha256', 'A1'), $this->record($session->id, 'A3'), $later)->status);
        self::assertSame(RotationStatus::SessionRevoked, $store->rotate(hash('sha256', 'A2'), $this->record($session->id, 'A3'), $later)->status);
        self::assertNull($store->findRefreshToken(hash('sha256', 'A3')));
    }

    #[Test]
    public function rotate_already_rotated_token_changes_nothing(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');
        $first = $this->record($session->id, 'A2');
        $store->rotate(hash('sha256', 'A1'), $first, $this->now());

        $result = $store->rotate(hash('sha256', 'A1'), $this->record($session->id, 'A3'), $this->now()->modify('+2 hours'));

        self::assertSame(RotationStatus::AlreadyRotated, $result->status);
        self::assertSame($session->id, $result->record?->sessionId);
        self::assertSame($this->now()->getTimestamp(), $result->record->rotatedAt?->getTimestamp());
        self::assertSame($first->id, $store->findRefreshToken(hash('sha256', 'A1'))?->replacedById);
        self::assertNull($store->findRefreshToken(hash('sha256', 'A3')));
    }

    #[Test]
    public function rotate_expired_token_changes_nothing(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');

        $result = $store->rotate(hash('sha256', 'A1'), $this->record($session->id, 'A2'), $this->now()->modify('+1 hour'));

        self::assertSame(RotationStatus::Expired, $result->status);
        self::assertNull($store->findRefreshToken(hash('sha256', 'A1'))?->rotatedAt);
        self::assertNull($store->findRefreshToken(hash('sha256', 'A2')));
    }

    #[Test]
    public function revoke_session_keeps_first_reason(): void
    {
        $store = $this->createStore();
        $session = $this->createSession($store, 'A');

        $store->revokeSession($session->id, 'logout', $this->now());
        $store->revokeSession($session->id, 'admin', $this->now()->modify('+1 minute'));

        $found = $store->findSession($session->id);

        self::assertSame('logout', $found?->revokeReason);
        self::assertSame($this->now()->getTimestamp(), $found->revokedAt?->getTimestamp());
    }

    #[Test]
    public function revoke_all_skips_excluded_revoked_expired_and_foreign_sessions(): void
    {
        $store = $this->createStore();
        $revoked = $this->createSession($store, 'A');
        $active = $this->createSession($store, 'B');
        $excluded = $this->createSession($store, 'C');
        $foreign = $this->createSession($store, 'D', '2');
        $expired = $this->createSession($store, 'E');
        $store->revokeSession($revoked->id, 'logout', $this->now());
        $store->rotate(hash('sha256', 'B1'), $this->record($active->id, 'B2', $this->now()->modify('+3 hours')), $this->now());
        $store->rotate(hash('sha256', 'C1'), $this->record($excluded->id, 'C2', $this->now()->modify('+3 hours')), $this->now());
        $store->rotate(hash('sha256', 'D1'), $this->record($foreign->id, 'D2', $this->now()->modify('+3 hours')), $this->now());

        $count = $store->revokeAllForSubject('1', 'logout_all', $this->now()->modify('+2 hours'), $excluded->id);

        self::assertSame(1, $count);
        self::assertSame('logout', $store->findSession($revoked->id)?->revokeReason);
        self::assertSame('logout_all', $store->findSession($active->id)?->revokeReason);
        self::assertNull($store->findSession($excluded->id)?->revokedAt);
        self::assertNull($store->findSession($foreign->id)?->revokedAt);
        self::assertNull($store->findSession($expired->id)?->revokedAt);
    }

    #[Test]
    public function list_active_sessions_skips_revoked_expired_and_foreign_sessions(): void
    {
        $store = $this->createStore();
        $active = $this->createSession($store, 'A');
        $revoked = $this->createSession($store, 'B');
        $this->createSession($store, 'C', '2');
        $store->revokeSession($revoked->id, 'logout', $this->now());

        $sessions = $store->listActiveSessions('1', $this->now());

        self::assertSame([$active->id], array_column($sessions, 'id'));
        self::assertSame([], $store->listActiveSessions('1', $active->expiresAt));

        $store->rotate(hash('sha256', 'A1'), $this->record($active->id, 'A2', $this->now()->modify('+3 hours')), $this->now());

        self::assertSame([$active->id], array_column($store->listActiveSessions('1', $active->expiresAt), 'id'));
    }


    abstract protected function createStore(): SessionStoreInterface;

    /** @return array<string, string> */
    protected function sessionMetadata(): array
    {
        return ['platform' => 'ios'];
    }


    private function createSession(
        SessionStoreInterface $store,
        string                $letter,
        string                $subject = '1',
    ): Session {
        $firstToken = $this->record($this->id($letter), $letter.'1');
        $session = new Session(
            id: $this->id($letter),
            subject: $subject,
            createdAt: $this->now(),
            lastUsedAt: $this->now(),
            expiresAt: $firstToken->expiresAt,
            absoluteExpiresAt: $this->now()->modify('+1 day'),
            metadata: $this->sessionMetadata(),
        );
        $store->create($session, $firstToken);

        return $session;
    }

    private function record(string $sessionId, string $secret, ?DateTimeImmutable $expiresAt = null): RefreshTokenRecord
    {
        return new RefreshTokenRecord(
            id: $this->id($secret),
            sessionId: $sessionId,
            tokenHash: hash('sha256', $secret),
            issuedAt: $this->now(),
            expiresAt: $expiresAt ?? $this->now()->modify('+1 hour'),
        );
    }

    private function id(string $suffix): string
    {
        return str_pad($suffix, 26, '0', STR_PAD_LEFT);
    }

    private function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('2026-12-01T12:00:00Z');
    }
}
