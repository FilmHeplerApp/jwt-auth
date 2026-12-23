<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Session;

use FilmHelper\JwtAuth\Session\InMemorySessionStore;
use FilmHelper\JwtAuth\Session\SessionStoreInterface;
use FilmHelper\JwtAuth\Tests\Support\SessionStoreContractTest;

final class InMemorySessionStoreTest extends SessionStoreContractTest
{
    protected function createStore(): SessionStoreInterface
    {
        return new InMemorySessionStore;
    }
}
