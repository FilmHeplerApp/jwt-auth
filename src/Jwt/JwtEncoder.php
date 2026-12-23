<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Jwt;

use FilmHelper\JwtAuth\Algorithm\AlgorithmRegistry;
use FilmHelper\JwtAuth\Encoding\Base64Url;
use FilmHelper\JwtAuth\Encoding\Json;
use FilmHelper\JwtAuth\Key\SigningKey;
use JsonException;

final readonly class JwtEncoder
{
    /**
     * @param  array<string, mixed>  $claims
     *
     * @throws JsonException
     */
    public function encode(array $claims, SigningKey $key): string
    {
        $header = ['alg' => $key->algorithm(), 'typ' => 'JWT', 'kid' => $key->kid()];
        $signingInput = Base64Url::encode(Json::encode($header)).'.'.Base64Url::encode(Json::encode($claims));
        $signature = AlgorithmRegistry::get($key->algorithm())->sign($signingInput, $key);

        return $signingInput.'.'.Base64Url::encode($signature);
    }
}
