<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

/**
 * Fast session state check. Called on every access token validation,
 * so the application should implement it with a cache.
 */
interface SessionStateCheckerInterface
{
    /** Returns false if the session is revoked or does not exist. */
    public function isSessionActive(string $sessionId): bool;
}
