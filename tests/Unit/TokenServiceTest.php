<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit;

use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Encoding\Json;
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
use FilmHelper\JwtAuth\Exception\UnknownKeyException;
use FilmHelper\JwtAuth\Jwt\JwtEncoder;
use FilmHelper\JwtAuth\Key\KeySet;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;
use FilmHelper\JwtAuth\Session\InMemorySessionStore;
use FilmHelper\JwtAuth\Tests\Support\FixedClock;
use FilmHelper\JwtAuth\Tests\Support\SequenceRandomGenerator;
use FilmHelper\JwtAuth\Token\TokenServiceConfig;
use FilmHelper\JwtAuth\TokenService;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class TokenServiceTest extends TestCase
{
    private FixedClock $clock;
    private InMemorySessionStore $store;
    private KeySet $keys;
    private SequenceRandomGenerator $random;
    private TokenService $service;


    public static function invalidCustomClaims(): iterable
    {
        foreach (['iss', 'aud', 'sub', 'sid', 'jti', 'typ', 'iat', 'nbf', 'exp'] as $name) {
            yield $name => [[$name => 'x']];
        }

        yield 'list instead of map' => [['admin']];
        yield 'null' => [['role' => null]];
        yield 'nested map' => [['role' => ['name' => 'admin']]];
        yield 'nested list' => [['roles' => [['admin']]]];
    }

    #[Test]
    public function issue_creates_access_token_claims(): void
    {
        $pair = $this->service->issue('42', ['role' => 'admin', 'scopes' => ['a', 'b']]);
        $claims = Json::decode(Base64Url::decode(explode('.', $pair->accessToken)[1]));
        $now = $this->clock->now()->getTimestamp();

        self::assertMatchesRegularExpression('/\A[0-9A-Z]{26}\z/', $claims['jti']);
        unset($claims['jti']);
        self::assertSame([
            'iss' => 'api',
            'aud' => 'mobile',
            'sub' => '42',
            'sid' => $pair->sessionId,
            'typ' => 'access',
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + 900,
            'role' => 'admin',
            'scopes' => ['a', 'b'],
        ], $claims);
        self::assertSame('Bearer', $pair->tokenType);
        self::assertSame($now + 900, $pair->accessTokenExpiresAt->getTimestamp());
        self::assertSame($now + 2_592_000, $pair->refreshTokenExpiresAt->getTimestamp());
    }

    #[Test]
    public function issue_stores_session_and_only_refresh_token_hash(): void
    {
        $pair = $this->service->issue('42', sessionMetadata: ['platform' => 'ios']);
        [$prefix, $sessionId, $secret] = explode('.', $pair->refreshToken);

        self::assertSame(['rt1', $pair->sessionId], [$prefix, $sessionId]);
        self::assertSame(32, strlen(Base64Url::decode($secret)));
        self::assertSame($sessionId, $this->store->findRefreshToken(hash('sha256', $secret))?->sessionId);
        self::assertSame(['platform' => 'ios'], $this->store->findSession($sessionId)?->metadata);
        self::assertStringNotContainsString($secret, var_export($this->store, true));
    }

    #[Test]
    public function token_pair_dump_hides_tokens(): void
    {
        $pair = $this->service->issue('42');
        $dump = print_r($pair, true);

        self::assertStringNotContainsString($pair->accessToken, $dump);
        self::assertStringNotContainsString($pair->refreshToken, $dump);
    }

    #[Test]
    #[DataProvider('invalidCustomClaims')]
    public function invalid_custom_claims_do_not_create_session(array $customClaims): void
    {
        try {
            $this->service->issue('42', $customClaims);
            self::fail('Exception expected.');
        } catch (InvalidArgumentException) {
            self::assertSame([], $this->service->listActiveSessions('42'));
        }
    }

    #[Test]
    public function issue_rejects_empty_subject(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->service->issue('');
    }

    #[Test]
    public function refresh_rotates_token_and_updates_custom_claims(): void
    {
        $first = $this->service->issue('42', ['role' => 'user']);
        $second = $this->service->refresh($first->refreshToken, ['role' => 'admin']);
        $claims = $this->service->validateAccessToken($second->accessToken);

        self::assertSame($first->sessionId, $second->sessionId);
        self::assertNotSame($first->refreshToken, $second->refreshToken);
        self::assertNotNull($this->store->findRefreshToken($this->hash($first->refreshToken))?->rotatedAt);
        self::assertSame('42', $claims->subject);
        self::assertSame(['role' => 'admin'], $claims->custom);
        self::assertSame($first->sessionId, $this->service->refresh($second->refreshToken)->sessionId);
    }

    #[Test]
    public function invalid_custom_claims_do_not_spend_refresh_token(): void
    {
        $pair = $this->service->issue('42');

        try {
            $this->service->refresh($pair->refreshToken, ['sub' => '1']);
            self::fail('Exception expected.');
        } catch (InvalidArgumentException) {
            self::assertSame($pair->sessionId, $this->service->refresh($pair->refreshToken)->sessionId);
        }
    }

    #[Test]
    public function repeated_refresh_within_grace_keeps_session(): void
    {
        $first = $this->service->issue('42');
        $second = $this->service->refresh($first->refreshToken);
        $this->clock->advance(5);

        $this->assertFails(RefreshTokenAlreadyRotatedException::class, $first->refreshToken);
        self::assertSame($first->sessionId, $this->service->refresh($second->refreshToken)->sessionId);
    }

    #[Test]
    #[TestWith([10])]
    #[TestWith([11])]
    public function repeated_refresh_after_grace_revokes_session(int $seconds): void
    {
        $first = $this->service->issue('42');
        $second = $this->service->refresh($first->refreshToken);
        $this->clock->advance($seconds);

        $this->assertFails(RefreshTokenReusedException::class, $first->refreshToken);
        self::assertSame('reuse_detected', $this->store->findSession($first->sessionId)?->revokeReason);
        $this->assertFails(SessionRevokedException::class, $second->refreshToken);
    }

    #[Test]
    public function refresh_rejects_expired_token(): void
    {
        $pair = $this->service->issue('42');
        $this->clock->advance(2_592_000);

        $this->assertFails(RefreshTokenExpiredException::class, $pair->refreshToken);
    }

    #[Test]
    public function refresh_is_limited_by_absolute_session_lifetime(): void
    {
        $pair = $this->service->issue('42');

        for ($day = 0; $day < 80; $day += 20) {
            $this->clock->advance(20 * 86_400);
            $pair = $this->service->refresh($pair->refreshToken);
        }

        $absoluteExpiresAt = $this->store->findSession($pair->sessionId)?->absoluteExpiresAt;
        self::assertEquals($absoluteExpiresAt, $pair->refreshTokenExpiresAt);

        $this->clock->advance(10 * 86_400);
        $this->assertFails(SessionExpiredException::class, $pair->refreshToken);
    }

    #[Test]
    #[TestWith([''])]
    #[TestWith(['rt2.00000000000000000000000001.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'])]
    #[TestWith(['rt1.short.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'])]
    #[TestWith(['rt1.00000000000000000000000001.short'])]
    #[TestWith(['rt1.00000000000000000000000001.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'])]
    public function refresh_rejects_invalid_token(string $token): void
    {
        $this->assertFails(InvalidRefreshTokenException::class, $token);
    }

    #[Test]
    public function unknown_secret_does_not_revoke_existing_session(): void
    {
        $pair = $this->service->issue('42');
        $forged = 'rt1.'.$pair->sessionId.'.'.Base64Url::encode(random_bytes(32));

        $this->assertFails(InvalidRefreshTokenException::class, $forged);
        self::assertTrue($this->store->isSessionActive($pair->sessionId));
    }

    #[Test]
    public function secret_cannot_be_used_with_session_of_another_user(): void
    {
        $attacker = $this->service->issue('1');
        $victim = $this->service->issue('2');
        $forged = str_replace($attacker->sessionId, $victim->sessionId, $attacker->refreshToken);

        $this->assertFails(InvalidRefreshTokenException::class, $forged);

        try {
            $this->service->revokeSessionByRefreshToken($forged);
            self::fail('Exception expected.');
        } catch (InvalidRefreshTokenException) {
            self::assertTrue($this->store->isSessionActive($victim->sessionId));
        }

        self::assertSame($attacker->sessionId, $this->service->refresh($attacker->refreshToken)->sessionId);
    }

    #[Test]
    public function revoked_session_is_rejected_only_with_checker(): void
    {
        $pair = $this->service->issue('42');
        $this->service->revokeSession($pair->sessionId);
        $withoutChecker = $this->createService(withChecker: false);

        self::assertSame($pair->sessionId, $withoutChecker->validateAccessToken($pair->accessToken)->sessionId);

        $this->expectException(SessionRevokedException::class);
        $this->service->validateAccessToken($pair->accessToken);
    }

    #[Test]
    public function revokes_session_by_refresh_token(): void
    {
        $pair = $this->service->issue('42');
        $this->service->revokeSessionByRefreshToken($pair->refreshToken);

        self::assertSame('logout', $this->store->findSession($pair->sessionId)?->revokeReason);
    }

    #[Test]
    public function revokes_all_sessions_except_given(): void
    {
        $this->service->issue('42');
        $this->service->issue('42');
        $current = $this->service->issue('42');

        self::assertSame(2, $this->service->revokeAllSessions('42', exceptSessionId: $current->sessionId));
        self::assertSame([$current->sessionId], array_column($this->service->listActiveSessions('42'), 'id'));
    }

    #[Test]
    #[TestWith([['typ' => 'refresh', 'sid' => 's'], InvalidTokenTypeException::class])]
    #[TestWith([['sid' => 's'], InvalidTokenTypeException::class])]
    #[TestWith([['typ' => 'access'], MissingClaimException::class])]
    #[TestWith([['typ' => 'access', 'sid' => ''], MalformedTokenException::class])]
    public function validate_rejects_foreign_token_kind(array $claims, string $exception): void
    {
        $now = $this->clock->now()->getTimestamp();
        $base = ['iss' => 'api', 'aud' => 'mobile', 'sub' => '42', 'jti' => 'j', 'iat' => $now, 'exp' => $now + 900];

        $this->expectException($exception);

        $this->service->validateAccessToken((new JwtEncoder)->encode([...$base, ...$claims], $this->keys->signingKey()));
    }

    #[Test]
    public function active_key_algorithm_must_be_allowed(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        $this->createService(allowedAlgorithms: ['HS256']);
    }

    #[Test]
    public function token_survives_key_rotation(): void
    {
        $pair = $this->service->issue('42');
        $old = $this->keys->verificationKey('main');
        $newPair = sodium_crypto_sign_keypair();
        $this->keys = new KeySet(
            SigningKey::eddsa('next', sodium_crypto_sign_secretkey($newPair)),
            VerificationKey::eddsa('next', sodium_crypto_sign_publickey($newPair)),
            $old,
        );
        $service = $this->createService();

        self::assertSame('42', $service->validateAccessToken($pair->accessToken)->subject);
        self::assertSame('42', $service->validateAccessToken($service->refresh($pair->refreshToken)->accessToken)->subject);
    }

    #[Test]
    public function compromised_key_removal_keeps_refresh_tokens(): void
    {
        $pair = $this->service->issue('42');
        $newPair = sodium_crypto_sign_keypair();
        $this->keys = new KeySet(
            SigningKey::eddsa('next', sodium_crypto_sign_secretkey($newPair)),
            VerificationKey::eddsa('next', sodium_crypto_sign_publickey($newPair)),
        );
        $service = $this->createService();
        $refreshed = $service->refresh($pair->refreshToken);

        self::assertSame('42', $service->validateAccessToken($refreshed->accessToken)->subject);

        $this->expectException(UnknownKeyException::class);

        $service->validateAccessToken($pair->accessToken);
    }

    #[Test]
    #[TestWith(['HS256'])]
    #[TestWith(['RS256'])]
    public function issues_and_validates_tokens_with_other_algorithms(string $algorithm): void
    {
        $this->keys = $algorithm === 'HS256' ? $this->hs256Keys() : $this->rs256Keys();
        $service = $this->createService(allowedAlgorithms: [$algorithm]);

        $pair = $service->issue('42', ['role' => 'admin']);
        $header = Json::decode(Base64Url::decode(explode('.', $pair->accessToken)[0]));
        $claims = $service->validateAccessToken($pair->accessToken);
        $refreshed = $service->validateAccessToken($service->refresh($pair->refreshToken)->accessToken);

        self::assertSame($algorithm, $header['alg']);
        self::assertSame(['42', ['role' => 'admin']], [$claims->subject, $claims->custom]);
        self::assertSame($pair->sessionId, $refreshed->sessionId);
    }

    #[Test]
    public function exception_reasons_are_stable(): void
    {
        $reasons = [];

        foreach (glob(__DIR__.'/../../src/Exception/*.php') as $file) {
            $class = 'FilmHelper\\JwtAuth\\Exception\\'.basename($file, '.php');

            if (is_subclass_of($class, TokenException::class)) {
                $reasons[] = (new $class)->reason();
            }
        }

        self::assertEqualsCanonicalizing([
            'malformed', 'unsupported_header', 'unsupported_algorithm', 'unknown_key', 'invalid_signature',
            'missing_claim', 'expired', 'not_yet_valid', 'invalid_issuer', 'invalid_audience', 'invalid_token_type',
            'session_revoked', 'session_expired', 'invalid_refresh_token', 'refresh_token_expired',
            'refresh_token_already_rotated', 'refresh_token_reused',
        ], $reasons);
    }


    protected function setUp(): void
    {
        $pair = sodium_crypto_sign_keypair();

        $this->clock = new FixedClock;
        $this->store = new InMemorySessionStore;
        $this->random = new SequenceRandomGenerator;
        $this->keys = new KeySet(
            SigningKey::eddsa('main', sodium_crypto_sign_secretkey($pair)),
            VerificationKey::eddsa('main', sodium_crypto_sign_publickey($pair)),
        );
        $this->service = $this->createService();
    }


    private function createService(bool $withChecker = true, array $allowedAlgorithms = ['EdDSA']): TokenService
    {
        return new TokenService(
            new TokenServiceConfig('api', 'mobile', allowedAlgorithms: $allowedAlgorithms),
            $this->keys,
            $this->store,
            $withChecker ? $this->store : null,
            $this->clock,
            $this->random,
        );
    }

    private function hs256Keys(): KeySet
    {
        $secret = random_bytes(32);

        return new KeySet(SigningKey::hs256('main', $secret), VerificationKey::hs256('main', $secret));
    }

    private function rs256Keys(): KeySet
    {
        $rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($rsa, $pem);

        return new KeySet(
            SigningKey::rs256('main', $pem),
            VerificationKey::rs256('main', openssl_pkey_get_details($rsa)['key']),
        );
    }

    private function assertFails(string $exception, string $refreshToken): void
    {
        try {
            $this->service->refresh($refreshToken);
            self::fail('Exception expected.');
        } catch (TokenException $caught) {
            self::assertInstanceOf($exception, $caught);
        }
    }

    private function hash(string $refreshToken): string
    {
        return hash('sha256', explode('.', $refreshToken)[2]);
    }
}
