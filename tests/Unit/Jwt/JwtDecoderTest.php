<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Tests\Unit\Jwt;

use Closure;
use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Encoding\Json;
use FilmHelper\JwtAuth\Exception\InvalidAudienceException;
use FilmHelper\JwtAuth\Exception\InvalidIssuerException;
use FilmHelper\JwtAuth\Exception\InvalidSignatureException;
use FilmHelper\JwtAuth\Exception\MalformedTokenException;
use FilmHelper\JwtAuth\Exception\MissingClaimException;
use FilmHelper\JwtAuth\Exception\TokenExpiredException;
use FilmHelper\JwtAuth\Exception\TokenNotYetValidException;
use FilmHelper\JwtAuth\Exception\UnknownKeyException;
use FilmHelper\JwtAuth\Exception\UnsupportedAlgorithmException;
use FilmHelper\JwtAuth\Exception\UnsupportedTokenHeaderException;
use FilmHelper\JwtAuth\Jwt\JwtDecoder;
use FilmHelper\JwtAuth\Jwt\JwtEncoder;
use FilmHelper\JwtAuth\Jwt\ValidationRules;
use FilmHelper\JwtAuth\Jwt\VerifiedJwt;
use FilmHelper\JwtAuth\Key\KeySet;
use FilmHelper\JwtAuth\Key\SigningKey;
use FilmHelper\JwtAuth\Key\VerificationKey;
use FilmHelper\JwtAuth\Tests\Support\FixedClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class JwtDecoderTest extends TestCase
{
    private FixedClock $clock;
    private SigningKey $signingKey;
    private string $publicKey;


    public static function invalidHeaders(): iterable
    {
        foreach (['crit', 'jku', 'jwk', 'x5u', 'x5c', 'cty'] as $field) {
            yield $field => [[$field => 'x'], UnsupportedTokenHeaderException::class];
        }

        yield 'alg none' => [['alg' => 'none'], UnsupportedAlgorithmException::class];
        yield 'alg is not a string' => [['alg' => 1], UnsupportedAlgorithmException::class];
        yield 'typ' => [['typ' => 'JWS'], MalformedTokenException::class];
        yield 'kid is not a string' => [['kid' => 1], MalformedTokenException::class];
        yield 'unknown kid' => [['kid' => 'other'], UnknownKeyException::class];
    }

    public static function invalidClaims(): iterable
    {
        yield 'exp string' => [['exp' => '9999999999'], MalformedTokenException::class];
        yield 'exp float' => [['exp' => 9999999999.5], MalformedTokenException::class];
        yield 'iat string' => [['iat' => '1'], MalformedTokenException::class];
        yield 'nbf null' => [['nbf' => null], MalformedTokenException::class];
        yield 'empty sub' => [['sub' => ''], MalformedTokenException::class];
        yield 'integer sub' => [['sub' => 1], MalformedTokenException::class];
        yield 'empty jti' => [['jti' => ''], MalformedTokenException::class];
        yield 'integer iss' => [['iss' => 1], MalformedTokenException::class];
        yield 'integer aud' => [['aud' => 1], MalformedTokenException::class];
        yield 'aud with integer' => [['aud' => ['mobile', 1]], MalformedTokenException::class];
        yield 'aud object' => [['aud' => ['a' => 'mobile']], MalformedTokenException::class];
        yield 'foreign iss' => [['iss' => 'other'], InvalidIssuerException::class];
        yield 'foreign aud' => [['aud' => 'other'], InvalidAudienceException::class];
        yield 'foreign aud list' => [['aud' => ['other', 'web']], InvalidAudienceException::class];
    }

    public static function wrongStructures(): iterable
    {
        yield 'empty string' => [static fn (string $token): string => ''];
        yield 'two parts' => [static fn (string $token): string => 'a.b'];
        yield 'four parts' => [static fn (string $token): string => 'a.b.c.d'];
        yield 'trailing dot' => [static fn (string $token): string => $token.'.'];
        yield 'five parts like JWE' => [static fn (string $token): string => $token.'.a.b'];
    }

    public static function malformedEncodings(): iterable
    {
        yield 'empty parts' => [static fn (string $token): string => '..'];
        yield 'Bearer prefix' => [static fn (string $token): string => 'Bearer '.$token];
        yield 'leading space' => [static fn (string $token): string => ' '.$token];
        yield 'trailing newline' => [static fn (string $token): string => $token."\n"];
    }

    #[Test]
    public function accepts_valid_token(): void
    {
        $jwt = $this->decode($this->token());

        self::assertSame(['alg' => 'EdDSA', 'typ' => 'JWT', 'kid' => 'main'], $jwt->header);
        self::assertSame('42', $jwt->subject());
        self::assertSame('token-id', $jwt->jti());
        self::assertSame($this->clock->now()->getTimestamp() + 900, $jwt->expiresAt()->getTimestamp());
        self::assertNull($jwt->claim('missing'));
    }

    #[Test]
    public function accepts_audience_list(): void
    {
        self::assertSame(['web', 'mobile'], $this->decode($this->token(['aud' => ['web', 'mobile']]))->claim('aud'));
    }

    #[Test]
    public function rejects_long_token(): void
    {
        $this->expectException(MalformedTokenException::class);
        $this->expectExceptionMessage('Token is too long.');

        $this->decode($this->token(['data' => str_repeat('a', 4096)]));
    }

    #[Test]
    #[DataProvider('wrongStructures')]
    public function rejects_wrong_structure(Closure $corrupt): void
    {
        $this->expectException(MalformedTokenException::class);
        $this->expectExceptionMessage('Token must have three parts.');

        $this->decode($corrupt($this->token()));
    }

    #[Test]
    #[DataProvider('malformedEncodings')]
    public function rejects_malformed_encoding(Closure $corrupt): void
    {
        $this->expectException(MalformedTokenException::class);

        $this->decode($corrupt($this->token()));
    }

    #[Test]
    public function rejects_empty_signature(): void
    {
        [$header, $claims] = explode('.', $this->token());

        $this->expectException(InvalidSignatureException::class);

        $this->decode($header.'.'.$claims.'.');
    }

    #[Test]
    #[DataProvider('invalidHeaders')]
    public function rejects_invalid_header(array $header, string $exception): void
    {
        $this->expectException($exception);

        $this->decode($this->signed($header, $this->claims()));
    }

    #[Test]
    public function rejects_algorithm_substitution(): void
    {
        $forgingKey = SigningKey::hs256('main', $this->publicKey);
        $token = (new JwtEncoder)->encode($this->claims(), $forgingKey);

        $this->expectException(UnsupportedAlgorithmException::class);

        $this->decode($token, ['EdDSA', 'HS256']);
    }

    #[Test]
    public function rejects_signature_of_another_key(): void
    {
        $otherKey = SigningKey::eddsa('main', sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair()));

        $this->expectException(InvalidSignatureException::class);

        $this->decode((new JwtEncoder)->encode($this->claims(), $otherKey));
    }

    #[Test]
    public function checks_signature_before_payload(): void
    {
        [$header, , $signature] = explode('.', $this->token());

        $this->expectException(InvalidSignatureException::class);

        $this->decode($header.'.***.'.$signature);
    }

    #[Test]
    #[TestWith(['iss'])]
    #[TestWith(['aud'])]
    #[TestWith(['sub'])]
    #[TestWith(['iat'])]
    #[TestWith(['exp'])]
    #[TestWith(['jti'])]
    public function rejects_missing_claim(string $claim): void
    {
        $claims = $this->claims();
        unset($claims[$claim]);

        $this->expectException(MissingClaimException::class);

        $this->decode($this->signed([], $claims));
    }

    #[Test]
    #[DataProvider('invalidClaims')]
    public function rejects_invalid_claim(array $claims, string $exception): void
    {
        $this->expectException($exception);

        $this->decode($this->token($claims));
    }

    #[Test]
    public function expires_exactly_after_leeway(): void
    {
        $token = $this->token();
        $this->clock->advance(929);
        $this->decode($token);
        $this->clock->advance(1);

        $this->expectException(TokenExpiredException::class);

        $this->decode($token);
    }

    #[Test]
    #[TestWith(['nbf'])]
    #[TestWith(['iat'])]
    public function rejects_token_from_future_beyond_leeway(string $claim): void
    {
        $now = $this->clock->now()->getTimestamp();
        $this->decode($this->token([$claim => $now + 30]));

        $this->expectException(TokenNotYetValidException::class);

        $this->decode($this->token([$claim => $now + 31]));
    }


    protected function setUp(): void
    {
        $pair = sodium_crypto_sign_keypair();

        $this->clock = new FixedClock;
        $this->signingKey = SigningKey::eddsa('main', sodium_crypto_sign_secretkey($pair));
        $this->publicKey = sodium_crypto_sign_publickey($pair);
    }


    private function decode(string $token, array $allowedAlgorithms = ['EdDSA']): VerifiedJwt
    {
        $keys = new KeySet($this->signingKey, VerificationKey::eddsa('main', $this->publicKey));
        $rules = new ValidationRules('api', 'mobile', allowedAlgorithms: $allowedAlgorithms);

        return new JwtDecoder($keys, $this->clock, $rules)->decode($token);
    }

    private function token(array $claims = []): string
    {
        return (new JwtEncoder)->encode([...$this->claims(), ...$claims], $this->signingKey);
    }

    private function signed(array $header, array $claims): string
    {
        $header = ['alg' => 'EdDSA', 'typ' => 'JWT', 'kid' => 'main', ...$header];
        $input = Base64Url::encode(Json::encode($header)).'.'.Base64Url::encode(Json::encode($claims));

        return $input.'.'.Base64Url::encode(sodium_crypto_sign_detached($input, $this->signingKey->material()));
    }

    private function claims(): array
    {
        $now = $this->clock->now()->getTimestamp();

        return ['iss' => 'api', 'aud' => 'mobile', 'sub' => '42', 'jti' => 'token-id', 'iat' => $now, 'exp' => $now + 900];
    }
}
