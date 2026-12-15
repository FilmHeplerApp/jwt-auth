# jwt-auth

JWT access tokens with rotating opaque refresh tokens. The package does not depend on a framework, HTTP layer or storage.

## Installation

```json
"repositories": [
    { "type": "vcs", "url": "git@github.com:<organization>/jwt-auth.git" }
],
"require": {
    "filmhelper/jwt-auth": "^1.0"
}
```

PHP 8.4 with `json`, `openssl` and `sodium` is required.

## Usage

```php
$tokens = new TokenService(
    config: new TokenServiceConfig(issuer: 'example-api', audience: 'example-app'),
    keys: new KeySet(
        KeyLoader::eddsaFromBase64($kid, $secretKey),
        KeyLoader::eddsaPublicFromBase64($kid, $publicKey),
    ),
    sessions: $sessionStore,
    sessionStateChecker: $sessionStateChecker,
    clock: new SystemClock,
    random: new SecureRandomGenerator,
);

$pair = $tokens->issue($userId, ['role' => $role], ['device_id' => $deviceId]);
$claims = $tokens->validateAccessToken($pair->accessToken);
$newPair = $tokens->refresh($pair->refreshToken, fn (Session $session): array => ['role' => $users->roleOf($session->subject)]);

$sessions = $tokens->listActiveSessions($userId);
$revoked = $tokens->revokeSessionForSubject($userId, $sessionId);
```

- `$sessionStore` implements `SessionStoreInterface`. `InMemorySessionStore` is for tests only.
- `$sessionStateChecker` makes revocation immediate for access tokens. With `null`, an access token works until it expires.
- A user request to end one of their sessions must go through `revokeSessionForSubject()`. It returns `false` for a session that does not exist, belongs to someone else, or is no longer active, which maps to 404. `revokeSession()` does not check the owner and is meant for the current session or for administrators.
- Token errors extend `TokenException`; map them by `reason()`. `InvalidKeyException` and `InvalidConfigurationException` are configuration errors and should stop the application at startup.

### Refreshing safely

**Do not call `refresh()` inside an outer database transaction.** When a stolen token is detected, the session is revoked and an exception is thrown. Rolling back the outer transaction would undo the revocation.

Custom claims for the new access token come from a callback. It receives the session and runs only after the token secret is verified, the session is found neither revoked nor expired and the token is neither rotated nor expired, so it is safe to load the user by `$session->subject` there. To refuse a blocked user, revoke the session inside the callback and throw: the refresh token stays unspent and the exception reaches the caller.

An access token never outlives its session, and an access token longer than `maxTokenLength` is never issued: `issue()` and `refresh()` throw `InvalidArgumentException` before anything is stored.

A repeated refresh within `reuseGraceSeconds` fails with `refresh_token_already_rotated` and keeps the session. The client should use the latest pair it has saved. If it has no newer pair because the first response was lost, the user has to sign in again: repeating the same token after the grace period is treated as theft and revokes the session.

## Keys

### Generating a key pair

```bash
vendor/bin/jwt-keygen eddsa --kid=<kid>
```

The command prints three lines, ready to paste into `.env`:

```dotenv
JWT_SIGNING_KEY_ID=<kid>
JWT_SIGNING_SECRET_KEY=<private key, base64>
JWT_VERIFICATION_PUBLIC_KEY=<public key, base64>
```

Nothing is saved to disk. Give every pair a new `kid`, for example the month it was created.

For tests and local development, `vendor/bin/jwt-keygen hs256 --kid=<kid>` prints a single random base64 secret for HS256.

### Environment variables

The package does not read the environment: the application loads the keys and passes them in. The recommended variables are:

| Variable | Contents | When set |
| --- | --- | --- |
| `JWT_SIGNING_KEY_ID` | `kid` of the active pair | Always |
| `JWT_SIGNING_SECRET_KEY` | Private key of the active pair, base64 | Always |
| `JWT_VERIFICATION_PUBLIC_KEY` | Public key of the active pair, base64 | Always |
| `JWT_PREVIOUS_KEY_ID` | `kid` of a second pair whose tokens are still accepted | Only during key rotation |
| `JWT_PREVIOUS_PUBLIC_KEY` | Public key of that second pair, base64 | Only during key rotation |

The `JWT_PREVIOUS_*` slot holds a public key only: tokens are never signed with it. During rotation it first holds the **new** key and then the **old** one, as described below.

Building the key set from these variables:

```php
$signingKeyId = getenv('JWT_SIGNING_KEY_ID');
$verificationKeys = [KeyLoader::eddsaPublicFromBase64($signingKeyId, getenv('JWT_VERIFICATION_PUBLIC_KEY'))];

if (getenv('JWT_PREVIOUS_KEY_ID')) {
    $verificationKeys[] = KeyLoader::eddsaPublicFromBase64(getenv('JWT_PREVIOUS_KEY_ID'), getenv('JWT_PREVIOUS_PUBLIC_KEY'));
}

$keys = new KeySet(
    KeyLoader::eddsaFromBase64($signingKeyId, getenv('JWT_SIGNING_SECRET_KEY')),
    ...$verificationKeys,
);
```

`KeySet` fails at startup if the signing key has no verification key with the same `kid`, if that verification key is not the signing key's pair (it signs and verifies a probe string), or if two verification keys share a `kid`.

### Key rotation

Rotation replaces the active pair A with a new pair B without signing anyone out. Each step is a separate deploy, so every server knows a key before any server signs with it.

**Step 1. Generate pair B.**

```bash
vendor/bin/jwt-keygen eddsa --kid=<kid B>
```

Keep all three printed values: they are used in steps 2 and 3.

**Step 2. Start accepting B.** Put B's public key into the second slot and deploy. Tokens are still signed with A.

```dotenv
JWT_SIGNING_KEY_ID=<kid A>
JWT_SIGNING_SECRET_KEY=<private key A>
JWT_VERIFICATION_PUBLIC_KEY=<public key A>
JWT_PREVIOUS_KEY_ID=<kid B>
JWT_PREVIOUS_PUBLIC_KEY=<public key B>
```

**Step 3. Start signing with B.** Make B the active pair, move A's public key into the second slot, and deploy. Delete A's private key: nothing is signed with it any more.

```dotenv
JWT_SIGNING_KEY_ID=<kid B>
JWT_SIGNING_SECRET_KEY=<private key B>
JWT_VERIFICATION_PUBLIC_KEY=<public key B>
JWT_PREVIOUS_KEY_ID=<kid A>
JWT_PREVIOUS_PUBLIC_KEY=<public key A>
```

**Step 4. Stop accepting A.** Wait until every access token signed with A has expired: the access token lifetime plus leeway, 15 minutes and 30 seconds by default. Then clear the second slot and deploy.

```dotenv
JWT_SIGNING_KEY_ID=<kid B>
JWT_SIGNING_SECRET_KEY=<private key B>
JWT_VERIFICATION_PUBLIC_KEY=<public key B>
JWT_PREVIOUS_KEY_ID=
JWT_PREVIOUS_PUBLIC_KEY=
```

| Step | Signs with | Accepts | `JWT_PREVIOUS_*` |
| --- | --- | --- | --- |
| Before | A | A | empty |
| 2 | A | A, B | B |
| 3 | B | B, A | A |
| 4 | B | B | empty |

Old keys are never removed automatically: step 4 has to be done by hand. With a single application server, steps 2 and 3 can be combined into one deploy.

Refresh tokens do not depend on signing keys, so rotation signs no one out.

### Compromised key

If the private key of the active pair leaks, do not wait. Generate a new pair and deploy it as in step 4: the new pair in the `JWT_SIGNING_*` and `JWT_VERIFICATION_PUBLIC_KEY` variables, with `JWT_PREVIOUS_*` empty. Access tokens signed with the leaked key are rejected at once with `unknown_key`. Refresh tokens keep working, so users stay signed in only if the client answers `unknown_key` with a refresh. If the application maps `unknown_key` to an error after which the client signs the user out, every user has to sign in again.

## Implementing a session store

`SessionStoreInterface::rotate()` must be atomic. In one transaction, lock the old token row and its session, then check in this order:

| Condition | Result | Changes |
| --- | --- | --- |
| Token hash not found | `notFound()` | none |
| Session revoked | `sessionRevoked()` | none |
| `rotatedAt` is set | `alreadyRotated($record)` | none |
| `expiresAt <= now` | `expired()` | none |
| Otherwise | `rotated()` | set `rotatedAt` and `replacedById`, insert the new token, set the session's `lastUsedAt` to now and `expiresAt` to the new token's `expiresAt` |

Other requirements:

- **Keep rotated tokens until the session's `absoluteExpiresAt`.** Reuse of a stolen token is detected only while its rotated record exists. If a cleanup job deletes rotated tokens earlier, a replayed token gets `invalid_refresh_token` and the session stays alive.
- **A session is active** while it is not revoked and its `expiresAt` is in the future (`Session::isActiveAt()`). `listActiveSessions()` and `revokeAllForSubject()` must use the same rule, so expired sessions are neither listed nor counted.
- **Revoking an already revoked session must keep the original date and reason.**
- **Invalidate the `SessionStateCheckerInterface` cache inside `revokeSession()` and `revokeAllForSubject()`.** The package revokes sessions itself when it detects token reuse, so invalidating the cache only in application code would leave a stolen access token working until it expires.

Check the implementation with the bundled contract tests. Add them to the application's `composer.json`:

```json
"autoload-dev": {
    "psr-4": {
        "FilmHelper\\JwtAuth\\Tests\\Support\\": "vendor/filmhelper/jwt-auth/tests/Support/"
    }
}
```

Extend `SessionStoreContractTest` and implement `createStore()`. If the test must extend the application's own base test case, for example one that boots a framework, use the `SessionStoreContractTests` trait instead. The tests use subjects `1` and `2`, which must exist if the store has a foreign key to users. If the store requires specific session metadata, override `sessionMetadata()`.

## Local development

Only Docker is required.

```bash
docker compose build
docker compose run --rm php composer install
docker compose run --rm php composer test
docker compose run --rm php composer coverage
```

### Xdebug

Xdebug connects to the IDE on port `9003` when a trigger is set:

```bash
docker compose run --rm -e XDEBUG_TRIGGER=1 php composer test
```

In PhpStorm, create a server named `jwt-auth` and map the project root to `/var/www/app`.
