# F02. Библиотека токенов: JWT access + ротируемый refresh

Статус: реализовано, ветка `first-stage`, до тега `v1.0.0`. Идентификаторы кода — на английском, пояснения — на русском.

Этот документ — полное ТЗ пакета `filmhelper/jwt-auth` в том виде, в котором пакет **реализован**. Он основан на исходном ТЗ
F02 из монолита (`docs/tasks/jwt_library/Jwt_library.md`, ветка `doc_for_tasks`) и дополнен решениями, принятыми при
реализации и ревью. Все отличия от исходного ТЗ собраны в разделе 15. Если этот документ и исходное ТЗ расходятся,
верен этот документ: он описывает код.

Публичное API для пользователей пакета кратко описано в `README.md`. Здесь — полная постановка: что пакет делает,
почему именно так, какие гарантии даёт и что обязано сделать приложение.

Связанные документы монолита: Roadmap, F03 auth (`docs/tasks/auth/Auth.md`), TZ.md 6.1.1, `docs/openapi.yaml`.

Зависимости: нет.

---

## 1. Цель

Пакет должен:

1. выпускать пару токенов: **access** — подписанный JWT с коротким сроком жизни, **refresh** — непрозрачную
   (opaque) случайную строку с долгим сроком жизни;
2. проверять access-токен: подпись, алгоритм, срок, издателя, аудиторию, тип, состояние сессии;
3. обновлять пару по refresh-токену с **ротацией**: каждый refresh-токен одноразовый, взамен выдаётся новая пара;
4. обнаруживать **повторное использование** уже обменянного refresh-токена и отзывать всю сессию;
5. отзывать одну сессию (в том числе с проверкой владельца) и все сессии субъекта;
6. показывать список активных сессий субъекта;
7. поддерживать ротацию ключей подписи без разлогина пользователей.

Пакет **не знает** про Laravel, HTTP, базу данных и Redis. Хранение сессий и refresh-токенов — через интерфейсы,
которые реализует приложение. В пакете есть только in-memory реализация для тестов.

Пакет **не читает** переменные окружения и конфигурацию: ключи, хранилище, часы и генератор случайности приложение
передаёт в конструктор `TokenService` (обычная инъекция зависимостей в одном PHP-процессе).

### 1.1. Почему access — JWT, а refresh — opaque

| | Access | Refresh |
| --- | --- | --- |
| Как часто проверяется | На каждый запрос | Раз в 15 минут |
| Что важно | Быстро проверить без хранилища | Мгновенно отозвать, одноразовость |
| Формат | JWT: проверка по подписи | Случайные 32 байта: проверка только по хранилищу |
| Где хранится на сервере | Нигде | Только SHA-256 секрета |

JWT-refresh не дал бы ничего, кроме риска: его всё равно нужно искать в хранилище ради ротации и отзыва, а
содержимое читается клиентом.

Недостаток JWT — его нельзя отозвать до истечения. Поэтому в access кладётся `sid` (id сессии), и
`TokenService::validateAccessToken()` по желанию приложения спрашивает у `SessionStateCheckerInterface`, жива ли
сессия (раздел 7.3). Приложение кэширует этот ответ, например в Redis, — проверка дешёвая, а отзыв мгновенный.

### 1.2. Термины

| Термин | Значение |
| --- | --- |
| Субъект (`subject`, claim `sub`) | Идентификатор пользователя в приложении, строка |
| Сессия | Одно устройство пользователя: цепочка сменяющих друг друга refresh-токенов |
| Ротация | Обмен refresh-токена на новую пару; старый токен помечается обменянным |
| Повторное использование (reuse) | Предъявление уже обменянного refresh-токена |
| Окно grace | `reuseGraceSeconds`: время после обмена, в течение которого повтор считается гонкой, а не кражей |
| Активная сессия | Не отозвана и срок её текущего refresh-токена не наступил (раздел 7.1) |
| `kid` | Идентификатор ключа в заголовке JWT, по нему выбирается ключ проверки |

---

## 2. Репозиторий и пакет

| Параметр | Значение |
| --- | --- |
| Репозиторий | `FilmHeplerApp/jwt-auth` (имя организации с опечаткой — реальное; в README заменено на `<organization>`) |
| Имя пакета | `filmhelper/jwt-auth` |
| Namespace | `FilmHelper\JwtAuth\` → `src/` |
| Тесты | `FilmHelper\JwtAuth\Tests\` → `tests/` (autoload-dev) |
| PHP | `>=8.4` |
| Обязательные расширения | `ext-sodium`, `ext-openssl`, `ext-json` |
| Зависимости `require` | **никаких** кроме PHP и расширений |
| Зависимости `require-dev` | `phpunit/phpunit ^12` |
| Лицензия | proprietary |
| CLI | `bin/jwt-keygen` (секция `bin` в `composer.json`, после установки — `vendor/bin/jwt-keygen`) |
| Composer-скрипты | `composer test` (phpunit), `composer coverage` (phpunit --coverage-text) |
| Версионирование | SemVer, теги `v1.0.0`. Любое изменение публичного API или формата токена — major |

Публикация версии — это git-тег. Монолит подключает пакет через `"type": "vcs"`, Composer считает версиями теги,
ветка `main` видна только как `dev-main`. На Packagist пакет не публикуется.

### 2.1. Структура

```text
jwt-auth/
├─ composer.json
├─ README.md                    подключение, примеры, ключи, ротация, требования к хранилищу
├─ CHANGELOG.md
├─ phpunit.xml                  наборы Unit и Vectors, failOnRisky, failOnWarning
├─ pint.json, .editorconfig     стиль, скопированы из монолита
├─ .gitattributes               eol=lf; /docker и /docker-compose.yml — export-ignore
├─ docker-compose.yml           сервис php для локальной разработки
├─ docker/php/                  Dockerfile (php:8.4-cli-alpine + xdebug + composer), xdebug.ini
├─ docs/
│  └─ Jwt_library.md            этот документ
├─ bin/
│  └─ jwt-keygen                генерация пары Ed25519 или секрета HS256
├─ src/
│  ├─ Algorithm/                SignatureAlgorithm, EdDsa, Hs256, Rs256, AlgorithmRegistry
│  ├─ Clock/                    ClockInterface, SystemClock
│  ├─ Encoding/                 Base64Url, Json
│  ├─ Exception/                TokenException и 17 наследников, InvalidKeyException, InvalidConfigurationException
│  ├─ Jwt/                      JwtEncoder, JwtDecoder, ValidationRules, VerifiedJwt
│  ├─ Key/                      SigningKey, VerificationKey, KeySet, KeyLoader, KeyConstraints
│  ├─ Random/                   RandomGeneratorInterface, SecureRandomGenerator, Ulid
│  ├─ Session/                  Session, RefreshTokenRecord, RotationResult, RotationStatus,
│  │                            SessionStoreInterface, SessionStateCheckerInterface, InMemorySessionStore
│  ├─ Token/                    TokenPair, AccessTokenClaims, RefreshToken, TokenServiceConfig
│  └─ TokenService.php
└─ tests/
   ├─ Unit/
   ├─ Vectors/                  эталонные векторы RFC 7515 и RFC 8037
   └─ Support/                  FixedClock, SequenceRandomGenerator, контрактные тесты хранилища
```

`tests/` намеренно **не** исключён из архива версии: монолит подключает контрактные тесты из
`vendor/filmhelper/jwt-auth/tests/Support`. `bin/` тоже попадает в архив.

### 2.2. Стиль кода

Как в монолите (Development_conventions, правила 1, 2, 4): `declare(strict_types=1)`, `final`/`final readonly`,
выравнивание параметров колонками, замыкающая запятая в многострочных сигнатурах и вызовах, две пустые строки между
группами членов класса, стиль Pint по `pint.json`.

Отличие от монолита: в пакете есть **phpDoc на английском** — у интерфейсов, публичных методов `TokenService`,
ключей, конфигурации и DTO. Пакет используют другие проекты, и подсказки IDE — часть его документации.

### 2.3. Локальная разработка

```bash
docker compose run --rm php composer install
docker compose run --rm php composer test
docker compose run --rm php composer coverage
```

Xdebug: `mode=debug,coverage`, `start_with_request=trigger`, порт 9003, `client_host=host.docker.internal`.
Отладка — с переменной `XDEBUG_TRIGGER=1`; в PhpStorm сервер `jwt-auth`, маппинг корня проекта на `/var/www/app`.

---

## 3. Кодирование

### 3.1. `Encoding/Base64Url`

```php
final class Base64Url
{
    public static function encode(string $bytes): string;
    public static function decode(string $text): string;   // @throws MalformedTokenException
}
```

- `encode`: `rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=')`.
- `decode` строгий, четыре проверки подряд:

| Проверка | Что отсекает |
| --- | --- |
| Регулярное выражение `\A[A-Za-z0-9\-_]*\z` | `=`, `+`, `/`, пробелы, переводы строк (именно `\z`, а не `$`: `$` пропустил бы `\n` в конце) |
| `strlen % 4 === 1` | Длины, которые честный кодировщик выдать не может (один символ = 6 бит, целого байта нет) |
| `base64_decode(..., strict: true)` после обратной замены и дополнения `=` до кратной 4 длины | Всё, что встроенная функция считает некорректным |
| Канонизация: `encode(decode($x)) === $x` | Неканоничные записи с ненулевыми битами-заполнителями (`YR` вместо `YQ`) |

Сообщение ошибки одно — `Invalid base64url value.` — и не содержит входных данных.

Зачем канонизация: у каждого токена должна быть ровно одна правильная запись. Иначе текст токена можно изменить,
не ломая подпись, и «тот же» токен выглядел бы как другой.

### 3.2. `Encoding/Json`

- `encode(array): string` — `json_encode` с `JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR`.
  Бросает `JsonException` (битая UTF-8, `INF`, `NAN`); `TokenService` превращает её в `InvalidArgumentException`
  (раздел 8.6).
- `decode(string): array` — `json_decode($s, true, 16, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING)`.
  - Ошибка разбора → `MalformedTokenException('Invalid JSON.')`.
  - Результат обязан быть JSON-объектом: массивом, и исходный текст начинается с `{`. Иначе
    `MalformedTokenException('JSON object expected.')`. Список `[1,2]` и скаляр `5` отклоняются.
  - Глубина 16 защищает от `[[[[...]]]]` на тысячи уровней.
  - `JSON_BIGINT_AS_STRING`: огромное число становится строкой, и проверка типа `exp` его отклонит, а не превратит
    молча в неточный float.
  - Дубли ключей PHP молча схлопывает — допустимо, так как подпись проверяется до разбора claims (6.2, шаг 6).

---

## 4. Алгоритмы подписи

```php
interface SignatureAlgorithm
{
    public function name(): string;                                                        // значение alg
    public function sign(string $signingInput, SigningKey $key): string;                   // сырые байты
    public function verify(string $signingInput, string $signature, VerificationKey $key): bool;
}
```

| Класс | `alg` | Реализация | Назначение |
| --- | --- | --- | --- |
| `Algorithm/EdDsa` | `EdDSA` | `sodium_crypto_sign_detached` / `sodium_crypto_sign_verify_detached`, Ed25519 (RFC 8037) | **Основной для production** |
| `Algorithm/Hs256` | `HS256` | `hash_hmac('sha256', ..., true)`, сравнение `hash_equals` | Тесты, локальная разработка |
| `Algorithm/Rs256` | `RS256` | `openssl_sign` / `openssl_verify(...) === 1` с `OPENSSL_ALGO_SHA256` | Запасной, для совместимости |

`AlgorithmRegistry::SUPPORTED = ['EdDSA', 'HS256', 'RS256']`; `AlgorithmRegistry::get($name)` — `match` по
фиксированному списку, неизвестное имя → `UnsupportedAlgorithmException`.

Требования:

- `none` не поддерживается вообще. Нет класса, нет ветки кода.
- Подпись сравнивается только функциями постоянного времени: `hash_equals` или встроенной проверкой sodium/openssl.
- `sign` и `verify` первым делом вызывают `KeyConstraints::assertAlgorithm()`: ключ другого алгоритма →
  `InvalidKeyException`.
- `verify` никогда не бросает на неверной подписи — возвращает `false`. Бросает только на ошибке ключа.
- `EdDsa::verify` сначала проверяет длину подписи (ровно 64 байта): `sodium_crypto_sign_verify_detached` на подписи
  другой длины бросает `SodiumException`, а подпись приходит из токена, то есть от отправителя.
- Подпись Ed25519 детерминированная: один ключ и одни данные всегда дают одни и те же 64 байта. Поэтому вектор
  RFC 8037 проверяется побайтным совпадением.

### 4.1. Почему EdDSA, а не HS256

- HS256 — один общий секрет: кто умеет проверять, тот умеет и выпускать. Любой второй сервис, проверяющий токены,
  смог бы их подделывать.
- EdDSA — асимметричный: подписывает только владелец приватного ключа (монолит), проверяющему достаточно публичного.
- Ключи короткие (32 байта публичный, 64 байта приватный в формате sodium), подпись быстрая, детерминированная.

---

## 5. Ключи

```php
final readonly class SigningKey
{
    public static function eddsa(string $kid, string $secretKey64Bytes): self;   // сырые байты, не base64
    public static function hs256(string $kid, string $secret): self;              // не короче 32 байт
    public static function rs256(string $kid, string $pemPrivateKey): self;       // PEM, RSA ≥ 2048 бит
    public function kid(): string;
    public function algorithm(): string;
    public function material(): string;                                           // секрет, не логировать
}

final readonly class VerificationKey
{
    public static function eddsa(string $kid, string $publicKey32Bytes): self;
    public static function hs256(string $kid, string $secret): self;
    public static function rs256(string $kid, string $pemPublicKey): self;
    public function kid(): string;
    public function algorithm(): string;
    public function material(): string;
}

final readonly class KeySet
{
    public function __construct(SigningKey $activeSigningKey, VerificationKey ...$verificationKeys);
    public function signingKey(): SigningKey;
    public function verificationKey(string $kid): VerificationKey;                 // @throws UnknownKeyException
}

final class KeyLoader
{
    public static function eddsaFromBase64(string $kid, string $base64Secret): SigningKey;
    public static function eddsaPublicFromBase64(string $kid, string $base64PublicKey): VerificationKey;
}
```

### 5.1. Устройство ключа

- Конструкторы `SigningKey` и `VerificationKey` **приватные**: ключ создаётся только фабриками, а фабрики проверяют
  данные до `new self`. Невалидный ключ создать нельзя.
- **Ключ жёстко связан с алгоритмом.** Фабрика `eddsa` всегда ставит `EdDSA`, выбрать «чужой» алгоритм нельзя. При
  проверке алгоритм берётся из ключа, найденного по `kid`, а `alg` из заголовка только сверяется с ним. Это закрывает
  атаку подмены алгоритма: токен с `alg: HS256`, подписанный HMAC с публичным ключом EdDSA/RSA как секретом.
- Внутри хранится `kid`, имя алгоритма и материал ключа в `SensitiveParameterValue`.

Проверки фабрик (`KeyConstraints`):

| Проверка | Правило | Ошибка |
| --- | --- | --- |
| `assertKid` | `\A[A-Za-z0-9._-]{1,64}\z` | `InvalidKeyException('Key id must match [A-Za-z0-9._-]{1,64}.')` |
| `assertLength` (EdDSA) | Приватный ровно 64 байта, публичный ровно 32 | `InvalidKeyException` |
| `assertHmacSecret` | Не короче 32 байт | `InvalidKeyException` |
| `assertPem` (RS256) | Строка начинается с `-----BEGIN ` — защищает от `file:///etc/passwd`, который openssl принял бы как путь | `InvalidKeyException` |
| `assertRsa` | Ключ разобран, тип RSA, `bits >= 2048` | `InvalidKeyException` |

Почему `kid` ограничен белым списком символов: он попадает в заголовок каждого токена, в `.env`, в логи, а в
будущем может оказаться в имени файла, URL (JWKS) или колонке БД. Простой ASCII без пробелов и `/` безопасен везде;
юникод дал бы визуально одинаковые, но разные `kid`. Ограничение касается **наших** ключей. `kid` из заголовка
входящего токена проверяется только на то, что это строка: поиск идёт по массиву в памяти, и любой посторонний `kid`
просто даёт `unknown_key`.

### 5.2. Защита материала ключа

- `__debugInfo` возвращает только `kid` и `algorithm` — `var_dump`, `print_r`, дампы фреймворков (Symfony VarDumper)
  не показывают байты ключа.
- Материал лежит в `SensitiveParameterValue`: его не показывают `var_export`, `json_encode`, стек вызовов в логах
  ошибок. `__debugInfo` от `var_export` не защищает — поэтому нужен именно `SensitiveParameterValue`.
- `__serialize` бросает `LogicException('Keys cannot be serialized.')`.
- Все параметры с ключевым материалом помечены `#[SensitiveParameter]` — значения скрываются в трассировке.
- Сообщения исключений не содержат ключей, токенов и хешей.

### 5.3. `KeySet`

В наборе ровно один **активный ключ подписи** — им подписываются все новые токены — и один или несколько
**ключей проверки**, индексированных по `kid`. Обычно ключ проверки один; во время ротации — два.

Конструктор проверяет при старте приложения и бросает `InvalidKeyException`, если:

1. `kid` ключей проверки повторяются — `Verification key ids must be unique.`;
2. у активного ключа подписи нет ключа проверки с тем же `kid` и алгоритмом —
   `Active signing key has no matching verification key.`;
3. ключ проверки с тем же `kid` — **не пара** ключу подписи: пакет подписывает пробную строку
   `'jwt-auth key pair check'` активным ключом и проверяет её парным — `Active signing key does not match its
   verification key.`. Содержимое строки не важно, важно только, что `sign` и `verify` получают одну и ту же строку.

Проверка 3 ловит ошибку ручной ротации: приватный ключ обновили, а публичный забыли. Без неё приложение запустилось
бы и выдавало токены, которые само отклоняет с `invalid_signature`, а клиенты бесконечно обновляли бы токены.
Цена — одна подпись и одна проверка при старте (для RS256 около миллисекунды).

### 5.4. `KeyLoader` и переменные окружения

`KeyLoader` декодирует **обычный** base64 (как его печатает `jwt-keygen`, через `base64_decode(..., true)`) и
вызывает фабрику EdDSA. Неверный base64 → `InvalidKeyException('Key is not valid base64.')`. В `SigningKey` попадают
сырые байты, base64 существует только снаружи пакета.

Рекомендуемые переменные окружения (пакет их не читает, это договорённость для приложения):

| Переменная | Содержимое | Когда задана |
| --- | --- | --- |
| `JWT_SIGNING_KEY_ID` | `kid` активной пары | Всегда |
| `JWT_SIGNING_SECRET_KEY` | Приватный ключ активной пары, base64 | Всегда |
| `JWT_VERIFICATION_PUBLIC_KEY` | Публичный ключ активной пары, base64 | Всегда |
| `JWT_PREVIOUS_KEY_ID` | `kid` второй пары, токены которой ещё принимаются | Только во время ротации |
| `JWT_PREVIOUS_PUBLIC_KEY` | Публичный ключ второй пары, base64 | Только во время ротации |

Слот `JWT_PREVIOUS_*` содержит только публичный ключ — им ничего не подписывается. `kid` для него нужен потому,
что декодер ищет ключ проверки по `kid` из заголовка токена.

Сборка набора ключей в приложении:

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

Путь приватного ключа целиком: человек один раз генерирует его `jwt-keygen` → кладёт в секреты окружения сервера →
приложение при каждом старте читает переменную → `KeyLoader` → `KeySet` → `TokenService` → `JwtEncoder` подписывает
им каждый access-токен. Ключ постоянный и одинаковый на всех серверах; в git не попадает.

### 5.5. Ротация ключей

Плановая замена активной пары A на новую пару B без разлогина. Каждый шаг — отдельный деплой, чтобы все серверы
знали ключ до того, как любой сервер начнёт им подписывать.

1. **Сгенерировать пару B:** `vendor/bin/jwt-keygen eddsa --kid=<kid B>`.
2. **Начать принимать B.** Публичный ключ B — во второй слот, подписываем по-прежнему A. Деплой.
   ```dotenv
   JWT_SIGNING_KEY_ID=<kid A>
   JWT_SIGNING_SECRET_KEY=<private key A>
   JWT_VERIFICATION_PUBLIC_KEY=<public key A>
   JWT_PREVIOUS_KEY_ID=<kid B>
   JWT_PREVIOUS_PUBLIC_KEY=<public key B>
   ```
3. **Начать подписывать B.** B — активная пара, публичный ключ A — во второй слот. Деплой. Приватный ключ A удалить.
   ```dotenv
   JWT_SIGNING_KEY_ID=<kid B>
   JWT_SIGNING_SECRET_KEY=<private key B>
   JWT_VERIFICATION_PUBLIC_KEY=<public key B>
   JWT_PREVIOUS_KEY_ID=<kid A>
   JWT_PREVIOUS_PUBLIC_KEY=<public key A>
   ```
4. **Перестать принимать A.** Через время жизни access-токена плюс leeway (по умолчанию 15 минут 30 секунд)
   очистить второй слот. Деплой.

| Шаг | Подписывает | Принимает | `JWT_PREVIOUS_*` |
| --- | --- | --- | --- |
| До | A | A | пусто |
| 2 | A | A, B | B |
| 3 | B | B, A | A |
| 4 | B | B | пусто |

- На шаге 2 в слоте `PREVIOUS` лежит **новый** ключ, на шаге 3 — старый. Имя слота отражает его роль только на шаге 3.
- Шаг 2 нужен из-за поочерёдного деплоя: обновлённый сервер уже подписывает B, а остальные должны его принимать.
  С одним сервером шаги 2 и 3 можно объединить.
- Старые ключи **не удаляются автоматически**: шаг 4 делается вручную.
- Refresh-токены от ключей не зависят, поэтому ротация никого не разлогинивает.

### 5.6. Утечка ключа

Если утёк приватный ключ активной пары — не ждать. Сгенерировать новую пару и задеплоить её сразу как на шаге 4:
новая пара в `JWT_SIGNING_*` и `JWT_VERIFICATION_PUBLIC_KEY`, `JWT_PREVIOUS_*` пустые. Все access-токены со старым
`kid` (в том числе поддельные) сразу получают `unknown_key`. Refresh-токены от ключей не зависят и продолжают
работать.

Пользователи не разлогиниваются **только если клиент отвечает на `unknown_key` вызовом refresh**: обновляет пару и
получает access-токен на новом ключе. Сам пакет этого не обеспечивает — всё решает то, в какой код ошибки
приложение превращает `unknown_key` и что клиент делает с этим кодом. Если `unknown_key` становится ошибкой, после
которой клиент сразу отправляет на вход (например, `AUTH_TOKEN_INVALID`, когда refresh вызывается только на
`AUTH_TOKEN_EXPIRED`), то после смены ключа входить заново придётся всем.

Варианты для приложения:

- клиент вызывает refresh на любую ошибку проверки access-токена и отправляет на вход, только если не удался сам
  refresh;
- приложение отдаёт для `unknown_key` тот же код, что и для истёкшего токена.

То же относится к плановой ротации (5.5), если шаг 4 сделан раньше, чем истекли все access-токены на старом ключе.

### 5.7. `bin/jwt-keygen`

```text
jwt-keygen eddsa --kid=<kid>    печатает три строки для .env:
                                JWT_SIGNING_KEY_ID=<kid>
                                JWT_SIGNING_SECRET_KEY=<64 байта, base64>
                                JWT_VERIFICATION_PUBLIC_KEY=<32 байта, base64>
jwt-keygen hs256 --kid=<kid>    печатает 64 случайных байта (random_bytes) в base64, для тестов и разработки
```

- Ничего не сохраняет на диск, пишет только в stdout.
- Неверные аргументы → `Usage: jwt-keygen eddsa|hs256 --kid=<kid>` в stderr, код выхода 1.
- Неверный `kid` (проверяется `KeyConstraints::assertKid`) → сообщение в stderr, код выхода 1.
- Сбой генерации (`random_bytes`, `sodium_crypto_sign_keypair`) ловится общим `try`/`catch (Throwable)`:
  `Key generation failed: <причина>` в stderr, код выхода 1.
- Вывод сначала собирается целиком и печатается одним `echo`: при `>> .env` в файл попадает либо полный набор
  переменных, либо ничего — ни мусор со стеком ошибки, ни половина ключей.
- Автозагрузка через `$_composer_autoload_path` (когда запущен из `vendor/bin`), иначе `../vendor/autoload.php`.

---

## 6. JWT: кодирование и проверка

### 6.1. `Jwt/JwtEncoder`

```php
final readonly class JwtEncoder
{
    public function encode(array $claims, SigningKey $key): string;   // @throws JsonException
}
```

1. Заголовок строго `{"alg": <alg ключа>, "typ": "JWT", "kid": <kid ключа>}` в этом порядке ключей.
2. `signingInput = b64url(json(header)) . '.' . b64url(json(claims))`.
3. `signature = AlgorithmRegistry::get(alg ключа)->sign(signingInput, key)`.
4. Результат `signingInput . '.' . b64url(signature)`.

### 6.2. `Jwt/JwtDecoder`

```php
final readonly class JwtDecoder
{
    public function __construct(KeySet $keys, ClockInterface $clock, ValidationRules $rules);
    public function decode(string $token): VerifiedJwt;   // @throws TokenException
}
```

Порядок проверок **строго такой**: дешёвые проверки раньше дорогих, недоверенные данные разбираются только после
подписи. Каждая ошибка — своё исключение (раздел 9).

| Шаг | Проверка | Ошибка |
| --- | --- | --- |
| 1 | `strlen($token) <= rules->maxTokenLength` | `MalformedTokenException('Token is too long.')` |
| 2 | Ровно три части через `.` | `MalformedTokenException('Token must have three parts.')` |
| 3 | Заголовок: строгий Base64Url + Json; ключи только из `{alg, typ, kid}` (любой другой, в том числе `crit`, `jku`, `jwk`, `x5u`, `x5c`, `cty`) | `MalformedTokenException` / `UnsupportedTokenHeaderException` |
| 4 | `typ === 'JWT'`; `alg` — из `rules->allowedAlgorithms`; `kid` — строка | `MalformedTokenException` / `UnsupportedAlgorithmException` / `MalformedTokenException` |
| 5 | Ключ по `kid`; `alg` заголовка совпадает с `algorithm()` ключа; подпись над **исходным текстом** `header.payload` | `UnknownKeyException` / `UnsupportedAlgorithmException` / `InvalidSignatureException` |
| 6 | Только теперь декодировать payload (Base64Url + Json) | `MalformedTokenException` |
| 7 | Есть `iss`, `aud`, `sub`, `iat`, `exp`, `jti` | `MissingClaimException('Claim "<name>" is missing.')` |
| 8 | `exp`, `iat`, `nbf` (если есть) — `int`; `sub`, `jti`, `iss` — непустые строки; `aud` — строка или список строк | `MalformedTokenException` |
| 9 | Время с допуском `leeway` | `TokenExpiredException` / `TokenNotYetValidException` |
| 10 | `iss === rules->issuer` | `InvalidIssuerException` |
| 11 | `rules->audience` содержится в `(array) aud` | `InvalidAudienceException` |

Время (шаг 9), `now` — секунды от `ClockInterface`:

- `now >= exp + leeway` → `TokenExpiredException` (граница: на секунде `exp + leeway` токен уже истёк);
- `nbf - leeway > now` или `iat - leeway > now` → `TokenNotYetValidException`.

Почему подпись до payload:

- payload до проверки подписи — произвольные данные от кого угодно; парсер JSON — лишняя поверхность атаки;
- любой изменённый токен получает один ответ `invalid_signature`, по разным ошибкам нельзя исследовать парсер;
- заголовок разбирается раньше вынужденно: из него берутся `kid` и `alg`.

Пустая подпись (`header.payload.`, «неподписанный токен» при честном `alg: EdDSA`) отклоняется на шаге 5
(`InvalidSignatureException`): `EdDsa::verify` проверяет длину подписи.

### 6.3. `Jwt/ValidationRules`

Настройки декодера — ровно то, что ему нужно, без TTL и сессий:

| Поле | По умолчанию | Ограничение |
| --- | --- | --- |
| `issuer` | — | непустая строка |
| `audience` | — | непустая строка |
| `leewaySeconds` | 30 | 0..300 |
| `allowedAlgorithms` | `['EdDSA']` | непустое подмножество `AlgorithmRegistry::SUPPORTED` |
| `maxTokenLength` | 4096 | 512..16384 |

Нарушение → `InvalidConfigurationException` в конструкторе. `TokenServiceConfig` сам собирает `ValidationRules`
из своих полей; напрямую его создаёт только тот, кто использует декодер без `TokenService` (например, другой
сервис, который только проверяет токены по публичному ключу).

### 6.4. `Jwt/VerifiedJwt`

`final readonly`: `array $header`, `array $claims`; методы `subject(): string`, `jti(): string`,
`issuedAt(): DateTimeImmutable`, `expiresAt(): DateTimeImmutable`, `claim(string $name): mixed` (`null`, если нет).
Объект существует только после всех проверок 6.2.

---

## 7. Сессии и refresh-токены

### 7.1. Модель

```text
Session (сессия = одно устройство = одна цепочка refresh-токенов)
  id                 string, 26 символов ULID (генерирует пакет)
  subject            string, id пользователя
  createdAt          DateTimeImmutable   момент входа, не меняется
  lastUsedAt         DateTimeImmutable   момент входа или последнего успешного refresh
  expiresAt          DateTimeImmutable   срок текущего refresh-токена; после него refresh невозможен
  absoluteExpiresAt  DateTimeImmutable   жёсткий предел жизни сессии, не продлевается; expiresAt никогда не позже
  revokedAt          ?DateTimeImmutable
  revokeReason       ?string             logout | logout_all | reuse_detected | admin | password_changed | custom
  metadata           array<string,string> произвольные данные приложения: device_id, platform, app_version, ...

  isActiveAt(now): bool                  revokedAt === null && expiresAt > now

RefreshTokenRecord
  id                 string ULID
  sessionId          string
  tokenHash          string, 64 hex-символа: hash('sha256', <секретная часть токена>)
  issuedAt           DateTimeImmutable
  expiresAt          DateTimeImmutable   min(issuedAt + refreshTtl, session.absoluteExpiresAt)
  rotatedAt          ?DateTimeImmutable  момент обмена на новый токен
  replacedById       ?string             id записи нового токена
```

**Правило активности сессии** — одно на весь пакет: сессия активна, пока она не отозвана и срок её текущего
refresh-токена (`expiresAt`) не наступил. Его используют `listActiveSessions`, `revokeAllForSubject` и
`revokeSessionForSubject`. Без `expiresAt` сессия, по которой refresh уже невозможен (пользователь не заходил больше
30 дней), числилась бы активной до 90 дней, а `revoked_sessions` в API был бы завышен.

`lastUsedAt` — время последнего **refresh**, а не последнего запроса к API: проверка access-токена в хранилище не
пишет. Отставание от реальности — не больше времени жизни access-токена. Поле нужно для `last_used_at` в
`GET /auth/sessions` монолита.

Сроки по умолчанию: refresh-токен 30 дней (скользящий: каждый refresh — ещё 30 дней), сессия 90 дней
(фиксированный, от входа). Активный пользователь всё равно входит заново раз в 90 дней; украденный токен нельзя
продлевать вечно.

### 7.2. Формат refresh-токена

```text
rt1.<sessionId>.<secret>
```

- `rt1` — префикс формата и версии: быстро отбраковать мусор, в будущем сменить формат.
- `sessionId` — ULID сессии (Crockford base32, `[0-9A-HJKMNP-TV-Z]{26}`). Не секрет.
- `secret` — `Base64Url::encode(random_bytes(32))`, 43 символа.
- Разбор — `RefreshToken::parse()` по регулярному выражению
  `\Art1\.([0-9A-HJKMNP-TV-Z]{26})\.([A-Za-z0-9\-_]{43})\z`, иначе `InvalidRefreshTokenException`. Разбор проверяет
  только формат, подлинность не подтверждает.
- В хранилище кладётся **только** `sha256(secret)` (`RefreshToken::hash()`). Сам токен пакет возвращает один раз в
  `TokenPair`.
- Быстрый хеш (SHA-256), а не bcrypt, допустим: в секрете 256 бит случайности, перебор невозможен.
- `RefreshToken::__debugInfo` показывает только `sessionId`.

**Секрет обязан принадлежать сессии из `sid`.** Перед любым действием по refresh-токену (`refresh`,
`revokeSessionByRefreshToken`) пакет ищет запись по хешу секрета и требует `record.sessionId === sid` из токена,
иначе `InvalidRefreshTokenException`. Без этого атакующий подставил бы **свой** настоящий секрет к **чужому** `sid`:
сессия нашлась бы по `sid` (жертвы), а обмен прошёл бы по хешу (атакующего) — и атакующий получил бы access-токен
жертвы; `revokeSessionByRefreshToken` отзывал бы чужую сессию.

### 7.3. Интерфейсы хранилища (реализует приложение)

```php
interface SessionStoreInterface
{
    public function create(Session $session, RefreshTokenRecord $firstToken): void;
    public function findSession(string $sessionId): ?Session;
    public function findRefreshToken(string $tokenHash): ?RefreshTokenRecord;
    public function rotate(string $oldTokenHash, RefreshTokenRecord $newToken, DateTimeImmutable $now): RotationResult;
    public function revokeSession(string $sessionId, string $reason, DateTimeImmutable $now): void;
    public function revokeAllForSubject(string $subject, string $reason, DateTimeImmutable $now, ?string $exceptSessionId = null): int;
    public function listActiveSessions(string $subject, DateTimeImmutable $now): array;   // list<Session>
}

interface SessionStateCheckerInterface
{
    public function isSessionActive(string $sessionId): bool;   // false: отозвана или не существует
}
```

Контракт методов:

| Метод | Требования |
| --- | --- |
| `create` | Атомарно сохранить сессию и её первый refresh-токен |
| `findSession` | Вернуть сессию в любом состоянии, в том числе отозванную и истёкшую |
| `findRefreshToken` | Вернуть запись в любом состоянии, в том числе обменянную и истёкшую |
| `rotate` | См. ниже |
| `revokeSession` | Для неизвестной или уже отозванной сессии ничего не делать: **первые** `revokedAt` и `revokeReason` сохраняются. Сбросить кеш `SessionStateChecker` |
| `revokeAllForSubject` | Отозвать сессии субъекта, **активные** на `$now` (`isActiveAt`), кроме `$exceptSessionId`; вернуть число отозванных этим вызовом. Сбросить кеш |
| `listActiveSessions` | Сессии субъекта, активные на `$now` (`isActiveAt`); вернуть `list` |
| `isSessionActive` | Быстро, лучше через кеш; вызывается на каждую проверку access-токена |

Время `$now` хранилище получает параметром и сравнивает с ним, а не с `NOW()` базы: иначе тесты с замороженным
временем станут нестабильными, а часы БД и приложения — разные часы.

**`rotate` обязан быть атомарным.** В одной транзакции заблокировать запись токена и её сессию, затем проверить
строго в этом порядке:

| # | Условие | Результат | Изменения |
| --- | --- | --- | --- |
| 1 | Запись по хешу не найдена | `RotationResult::notFound()` | нет |
| 2 | Сессия отозвана | `RotationResult::sessionRevoked()` | нет |
| 3 | `rotatedAt !== null` | `RotationResult::alreadyRotated($record)` | нет |
| 4 | `expiresAt <= $now` | `RotationResult::expired()` | нет |
| 5 | Иначе | `RotationResult::rotated()` | у старой записи `rotatedAt = $now`, `replacedById = newToken.id`; вставить `newToken`; у сессии `lastUsedAt = $now`, `expiresAt = newToken.expiresAt` |

Почему порядок важен:

- «Сессия отозвана» раньше «уже обменян»: после выхода старый токен должен давать `session_revoked`, а не 409
  `already_rotated`, который означает «сессия жива, возьмите последнюю пару».
- «Уже обменян» раньше «истёк»: повтор обменянного токена после его срока — всё равно повтор, и он должен
  обнаруживаться как кража.
- Обновление сессии — в той же транзакции, что и обмен: иначе при сбое между ними токен оказался бы обменян, а
  сессия — с устаревшим `expiresAt`, и `listActiveSessions` скрыл бы живую сессию.

Дополнительные требования к реализации:

1. **Обменянные записи хранить до `absoluteExpiresAt` сессии.** Повтор украденного токена распознаётся только пока
   его запись существует. Если уборка удалит её раньше, повтор получит `invalid_refresh_token`, сессия останется
   жить, причина `reuse_detected` не появится. Чистить токены вместе с истёкшими сессиями:
   ```sql
   DELETE FROM refresh_tokens
   WHERE session_id IN (SELECT id FROM sessions WHERE absolute_expires_at < now())
   ```
2. **Кеш `SessionStateCheckerInterface` сбрасывать внутри `revokeSession()` и `revokeAllForSubject()` хранилища**,
   а не в контроллерах. Пакет сам вызывает `revokeSession(..., 'reuse_detected')` при обнаружении кражи, мимо кода
   приложения. Если кеш сбрасывается только в контроллере, после обнаруженной кражи access-токен вора работал бы
   ещё до 15 минут.
3. Повторный отзыв не перезаписывает причину: в PostgreSQL —
   `UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`.
4. Активность сессии — строго `expires_at > $now` (на секунде `expiresAt` сессия уже не активна).

`SessionStateCheckerInterface` — отдельный узкий интерфейс, чтобы приложение реализовало его через кеш (Redis), а
хранилище — через БД.

`InMemorySessionStore` (реализует оба интерфейса) — для тестов пакета и приложения, не для production. Его
`isSessionActive` возвращает `true` для существующей неотозванной сессии.

### 7.4. Обнаружение повторного использования

Если `rotate` вернул `alreadyRotated` (пришёл уже обменянный токен, сессия не отозвана):

- прошло **меньше** `reuseGraceSeconds` (по умолчанию 10) с `rotatedAt` → `RefreshTokenAlreadyRotatedException`,
  сессия **не** отзывается. Это гонка: мобильный клиент отправил два refresh одновременно или повторил запрос
  после таймаута. Клиент должен взять последнюю сохранённую пару;
- прошло `reuseGraceSeconds` **или больше** → токен считается украденным: `revokeSession(sessionId,
  'reuse_detected')` и `RefreshTokenReusedException`. Отзываются и легитимный клиент, и злоумышленник; пользователь
  входит заново.

| Прошло с обмена | Результат |
| --- | --- |
| 5 секунд | `refresh_token_already_rotated`, сессия жива |
| ровно 10 секунд | `refresh_token_reused`, сессия отозвана |
| 11 секунд | `refresh_token_reused`, сессия отозвана |

Если хеш не найден, но `sessionId` из токена существует, — это подбор или повреждение. Сессию **не** отзывать
(иначе любой, кто знает `sessionId`, разлогинит пользователя), бросить `InvalidRefreshTokenException`. Отзывать
сессию можно только при доказательстве компрометации, а доказательство — предъявленный настоящий секрет.

---

## 8. Сервис токенов `TokenService`

Единственная точка входа для приложения.

```php
final readonly class TokenService
{
    public function __construct(
        TokenServiceConfig            $config,
        KeySet                        $keys,
        SessionStoreInterface         $sessions,
        ?SessionStateCheckerInterface $sessionStateChecker,
        ClockInterface                $clock,
        RandomGeneratorInterface      $random,
    );

    public function issue(string $subject, array $customClaims = [], array $sessionMetadata = []): TokenPair;
    public function refresh(string $refreshToken, ?Closure $customClaims = null): TokenPair;
    public function validateAccessToken(string $accessToken): AccessTokenClaims;
    public function revokeSession(string $sessionId, string $reason = 'logout'): void;
    public function revokeSessionByRefreshToken(string $refreshToken, string $reason = 'logout'): void;
    public function revokeSessionForSubject(string $subject, string $sessionId, string $reason = 'logout'): bool;
    public function revokeAllSessions(string $subject, string $reason = 'logout_all', ?string $exceptSessionId = null): int;
    public function listActiveSessions(string $subject): array;   // list<Session>
}
```

Конструктор бросает `InvalidConfigurationException('Active signing key algorithm is not allowed.')`, если алгоритм
активного ключа не входит в `allowedAlgorithms`: иначе сервис выпускал бы токены, которые сам отклоняет.

### 8.1. `TokenServiceConfig`

| Поле | По умолчанию | Ограничения |
| --- | --- | --- |
| `issuer` | — (обязательно) | непустая строка |
| `audience` | — (обязательно) | непустая строка |
| `accessTtlSeconds` | 900 (15 минут) | 60..3600 |
| `refreshTtlSeconds` | 2 592 000 (30 дней) | 3600..31 536 000 |
| `sessionAbsoluteTtlSeconds` | 7 776 000 (90 дней) | ≥ `refreshTtlSeconds` |
| `leewaySeconds` | 30 | 0..300 |
| `reuseGraceSeconds` | 10 | 0..60 |
| `allowedAlgorithms` | `['EdDSA']` | непустой подсписок `AlgorithmRegistry::SUPPORTED` |
| `maxTokenLength` | 4096 | 512..16384 |

Нарушение — `InvalidConfigurationException` в конструкторе. Свойство `validationRules` (раздел 6.3) собирается
из этих полей.

### 8.2. `issue`

1. Пустой `subject` → `InvalidArgumentException('Subject must not be empty.')`.
2. `now = clock->now()`, `absoluteExpiresAt = now + sessionAbsoluteTtl`.
3. Сформировать `Session`: новый ULID, `createdAt = lastUsedAt = now`,
   `expiresAt = min(now + refreshTtl, absoluteExpiresAt)`, `metadata = $sessionMetadata`.
4. Сгенерировать refresh-токен и `RefreshTokenRecord` с хешем и тем же `expiresAt`.
5. Собрать и подписать пару (8.6). Любая ошибка claims бросается **здесь**, до записи в хранилище.
6. `sessions->create(session, record)`.
7. Вернуть `TokenPair`.

### 8.3. `refresh`

```php
$tokens->refresh($refreshToken, fn (Session $session): array => [
    'role' => $users->roleOf($session->subject),
]);
```

Шаги:

1. Разобрать `rt1.<sid>.<secret>`; неверный формат → `InvalidRefreshTokenException`.
2. Найти запись по `sha256(secret)`; если записи нет или `record.sessionId !== sid` → `InvalidRefreshTokenException`
   (7.2). Сессию при этом не трогать.
3. Найти сессию; если её нет → `InvalidRefreshTokenException`.
4. `now >= session.absoluteExpiresAt` → `SessionExpiredException` (до `rotate`).
5. `session.revokedAt !== null` → `SessionRevokedException`.
6. `record.rotatedAt !== null` → правило 7.4 (`already_rotated` или `reused` с отзывом сессии).
7. `record.expiresAt <= now` → `RefreshTokenExpiredException`.
8. Сгенерировать новый refresh-токен и запись: тот же `sessionId`,
   `expiresAt = min(now + refreshTtl, absoluteExpiresAt)`.
9. Вызвать колбэк `$customClaims($session)`, если он передан; иначе custom claims пустые.
10. Собрать и подписать пару (8.6).
11. `result = sessions->rotate(hash, newRecord, now)`.
12. По результату: `rotated` → вернуть пару; `alreadyRotated` → правило 7.4; `expired` →
    `RefreshTokenExpiredException`; `sessionRevoked` → `SessionRevokedException`; `notFound` →
    `InvalidRefreshTokenException`.

Шаги 4–7 повторяют проверки `rotate` в том же порядке, но до колбэка: колбэк не вызывается для токена, который
`rotate` всё равно отклонит. Без шага 7 колбэк отрабатывал бы для токена, истёкшего на 31-й день, и если он
отказывает заблокированному пользователю, клиент получил бы его ошибку вместо `refresh_token_expired`.

Последнее слово остаётся за `rotate` (шаги 11–12): между чтением записи и обменом другой запрос может успеть
обменять тот же токен или отозвать сессию — в том числе изнутри колбэка. Тогда пара не возвращается, а ошибка та же,
что при ранней проверке.

**Пара собирается и подписывается до `rotate`.** Если колбэк бросит исключение, custom claims невалидны, данные не
кодируются в JSON, токен слишком длинный или подпись не удалась — refresh-токен **не потрачен**. Иначе ошибка в
коде сервера тратила бы токен, и следующий запрос клиента считался бы повтором: в первые 10 секунд 409, позже —
отзыв сессии.

**Колбэк custom claims.**

- Тип: `(Closure(Session): array<string, scalar|list<scalar>>)|null`, описан в phpDoc. PHP не умеет выражать
  сигнатуру замыкания в типе, поэтому параметр объявлен как `?Closure`; тип колбэка проверяют PhpStorm, PHPStan и
  Psalm.
- Вызывается только после проверки секрета, для неотозванной и неистёкшей сессии и для необменянного и неистёкшего
  токена. Поэтому в нём безопасно загрузить пользователя по `$session->subject`. Для поддельного, обменянного и
  истёкшего токена и для отозванной сессии колбэк не вызывается.
- Неверный колбэк падает до `rotate`: другой тип параметра → `TypeError`, лишние обязательные параметры →
  `ArgumentCountError`, не массив в ответе → `TypeError`. Колбэк без параметров (`fn (): array => [...]`) допустим.
- Заблокированный пользователь: внутри колбэка отозвать сессию (`$tokens->revokeSession($session->id, 'admin')`) и
  бросить исключение — refresh-токен не потрачен, исключение дойдёт до вызывающего кода.
- Custom claims передаются заново при каждом refresh: приложение кладёт актуальную роль, поэтому смена роли попадает
  в access-токен после следующего refresh (не позже 15 минут) без отзыва сессии. Пакет custom claims не хранит.

**Транзакции.** Не вызывать `refresh()` внутри внешней транзакции БД приложения: при обнаружении кражи сессия
отзывается и бросается исключение, и откат внешней транзакции отменил бы отзыв.

### 8.4. `validateAccessToken`

1. `JwtDecoder::decode` (все проверки 6.2).
2. Claim `typ === 'access'`, иначе `InvalidTokenTypeException`. Не даёт выдать за access-токен другой JWT,
   подписанный тем же ключом (например, будущий токен подтверждения email).
3. Claim `sid`: нет → `MissingClaimException('Claim "sid" is missing.')`; не строка или пустой →
   `MalformedTokenException`.
4. Если `sessionStateChecker !== null` и `isSessionActive(sid) === false` → `SessionRevokedException`.
5. Вернуть `AccessTokenClaims`.

Без checker отозванная сессия не мешает access-токену работать до его `exp` — это свойство JWT, оно закреплено
тестом. С checker отзыв действует сразу, ценой обращения к кешу на каждый запрос.

### 8.5. Отзыв и список сессий

| Метод | Назначение | Поведение |
| --- | --- | --- |
| `revokeSession($sessionId, $reason = 'logout')` | Выход из текущей сессии (`sid` из проверенного access-токена), администрирование | **Не** проверяет владельца |
| `revokeSessionByRefreshToken($token, $reason = 'logout')` | Выход по refresh-токену | Проверяет формат и что секрет принадлежит сессии (7.2), иначе `InvalidRefreshTokenException` |
| `revokeSessionForSubject($subject, $sessionId, $reason = 'logout')` | Пользователь завершает одну из **своих** сессий (`DELETE /auth/sessions/{id}`) | Возвращает `false`, если сессии нет, она чужая или уже не активна (→ 404); иначе отзывает и возвращает `true` |
| `revokeAllSessions($subject, $reason = 'logout_all', $except = null)` | «Выйти на всех устройствах», смена пароля (`password_changed`) | Отзывает только активные сессии, возвращает их число (`revoked_sessions`) |
| `listActiveSessions($subject)` | Экран «Активные сеансы» | Активные сессии, `list<Session>` |

`revokeSessionForSubject` существует, чтобы IDOR был невозможен по построению: если монолит забудет сверить
владельца, `revokeSession($id)` позволил бы завершить чужую сессию по известному id.

### 8.6. Сборка пары и claims access-токена

| Claim | Значение |
| --- | --- |
| `iss` | `config.issuer` |
| `aud` | `config.audience` |
| `sub` | `session.subject` |
| `sid` | `session.id` |
| `jti` | новый ULID |
| `typ` | `access` |
| `iat` | now (int) |
| `nbf` | now (int) |
| `exp` | `min(now + accessTtl, session.absoluteExpiresAt)` (int) |
| прочие | custom claims |

- **Access-токен не переживает сессию**: `exp` ограничен `absoluteExpiresAt`, так же как срок refresh-токена.
- Custom claims раскрываются **последними**. Поэтому зарезервированные имена (`iss`, `aud`, `sub`, `sid`, `jti`,
  `typ`, `iat`, `nbf`, `exp`) запрещены: иначе `['sub' => '1']` подменил бы владельца токена.
- Проверки custom claims (`InvalidArgumentException`):
  - имя — строка и не зарезервировано: `Custom claim name "<name>" is not allowed.`;
  - значение — скаляр или список скаляров (`array_is_list`): `Custom claim "<name>" must be a scalar or a list of scalars.`
    Запрещены `null`, ассоциативные массивы, вложенные списки, объекты;
  - данные кодируются в JSON: битая UTF-8 в subject, имени или значении, `INF`, `NAN` →
    `Subject and custom claims must be encodable as JSON: <причина>` (исходная `JsonException` — в `previous`);
  - длина готового access-токена не больше `maxTokenLength`:
    `Access token is longer than maxTokenLength, reduce custom claims.` Иначе сервис выпустил бы токен, который сам
    отклоняет с `Token is too long.`
- Все проверки — до записи в хранилище и до `rotate`.

### 8.7. `TokenPair`

```php
final readonly class TokenPair
{
    public string            $accessToken;
    public DateTimeImmutable $accessTokenExpiresAt;
    public string            $refreshToken;
    public DateTimeImmutable $refreshTokenExpiresAt;
    public string            $sessionId;
    public string            $tokenType;            // всегда 'Bearer'
}
```

- `tokenType` описывает способ предъявления (`Authorization: Bearer <token>`, RFC 6750, `token_type` из OAuth 2.0),
  а не формат токена. Формат (`JWT`) — в поле `typ` заголовка, и клиенту он не важен.
- `__debugInfo` скрывает оба токена. `var_export` по-прежнему покажет публичные свойства — это ограничение PHP.

### 8.8. `AccessTokenClaims`

`final readonly`: `subject`, `sessionId`, `jti`, `issuedAt`, `expiresAt`, `custom` (все claims, кроме
зарезервированных). Это и есть «объект access-токена» для приложения; отдельного класса над строкой access-токена
нет, потому что у строки нет собственного поведения: формат и подпись принадлежат `JwtEncoder`/`JwtDecoder`.

---

## 9. Исключения

Все исключения токенов наследуют `FilmHelper\JwtAuth\Exception\TokenException` (abstract, extends
`RuntimeException`). У каждого метод `reason(): string` со стабильным машинным кодом — приложение переводит его в
HTTP без `instanceof`-лестницы, мобильный клиент решает по нему, что делать. Изменение кода — ломающее изменение.
Конструктор `final`, сообщение по умолчанию равно `reason()`.

| Класс | `reason()` | Когда |
| --- | --- | --- |
| `MalformedTokenException` | `malformed` | Длина, структура, base64, JSON, типы claims, `typ` заголовка, `sid` |
| `UnsupportedTokenHeaderException` | `unsupported_header` | Лишние поля заголовка |
| `UnsupportedAlgorithmException` | `unsupported_algorithm` | `alg` не разрешён или не совпал с ключом |
| `UnknownKeyException` | `unknown_key` | Нет ключа с таким `kid` |
| `InvalidSignatureException` | `invalid_signature` | Подпись не сошлась |
| `MissingClaimException` | `missing_claim` | Нет обязательного claim (в том числе `sid`) |
| `TokenExpiredException` | `expired` | `exp + leeway` прошёл |
| `TokenNotYetValidException` | `not_yet_valid` | `nbf`/`iat` в будущем дальше leeway |
| `InvalidIssuerException` | `invalid_issuer` | Чужой `iss` |
| `InvalidAudienceException` | `invalid_audience` | Наша аудитория не в `aud` |
| `InvalidTokenTypeException` | `invalid_token_type` | `typ` не `access` |
| `SessionRevokedException` | `session_revoked` | Сессия отозвана |
| `SessionExpiredException` | `session_expired` | Наступил `absoluteExpiresAt` |
| `InvalidRefreshTokenException` | `invalid_refresh_token` | Формат, хеш не найден, секрет от другой сессии |
| `RefreshTokenExpiredException` | `refresh_token_expired` | Срок refresh-токена прошёл (пользователь давно не заходил) |
| `RefreshTokenAlreadyRotatedException` | `refresh_token_already_rotated` | Повтор в окне grace, сессия жива |
| `RefreshTokenReusedException` | `refresh_token_reused` | Повтор вне окна, сессия отозвана |

Не `TokenException` — ошибки конфигурации, приложение должно падать на старте, а не отвечать 401:

- `InvalidKeyException extends InvalidArgumentException` — неверный ключ, `kid`, несовпадающая пара;
- `InvalidConfigurationException extends InvalidArgumentException` — неверные параметры конфигурации.

Ошибки вызывающего кода — стандартный `InvalidArgumentException`: пустой subject, неверные custom claims, данные не
в UTF-8, слишком длинный access-токен.

Сообщения исключений не содержат токенов, ключей, секретов и хешей.

---

## 10. Вспомогательные интерфейсы

```php
interface ClockInterface
{
    public function now(): DateTimeImmutable;
}

interface RandomGeneratorInterface
{
    public function bytes(int $length): string;   // ровно $length байт; в production — криптостойкий
}
```

- `SystemClock` — `new DateTimeImmutable('now', new DateTimeZone('UTC'))`. Явная зона: иначе даты, которые пакет
  отдаёт наружу, зависели бы от `date.timezone` сервера.
- `SecureRandomGenerator` — `random_bytes`.
- `Ulid` — генератор ULID на `ClockInterface` и `RandomGeneratorInterface`: 48 бит миллисекунд (10 символов) и
  80 бит случайности (две части по 5 байт, по 8 символов), Crockford base32 без `I`, `L`, `O`, `U`, 26 символов.
  Монотонность внутри одной миллисекунды не требуется.
- Для тестов: `FixedClock` (с `advance(int $seconds)`), `SequenceRandomGenerator` (детерминированные байты).

Зачем ULID: пакет сам создаёт id сессии, записи токена и `jti` до записи в хранилище (пару нужно собрать и
подписать заранее, а пакет не знает про БД). ULID уникален без координации, сортируется по времени создания (новые
строки дописываются в конец индекса БД), короче UUID и безопасен в URL и в refresh-токене. ULID — не секрет.

PSR-20 не используется намеренно: пакет без внешних зависимостей.

---

## 11. Требования безопасности (чек-лист ревью)

1. Нет алгоритма `none`, нет выбора ключа по `alg` из токена; алгоритм привязан к ключу.
2. Подпись проверяется до разбора payload.
3. Все сравнения секретов — `hash_equals` или встроенные функции sodium/openssl.
4. Строгий Base64Url с канонизацией.
5. Ограничение длины токена (на входе и на выходе) и глубины JSON.
6. Обязательные `exp`, `iss`, `aud`, `typ`, `sid`.
7. Refresh хранится только хешем; одноразовый; повторное использование отзывает сессию; обменянные записи хранятся
   до конца жизни сессии.
8. Секрет refresh-токена обязан принадлежать сессии из `sid`.
9. Ключи не утекают в логи, дампы, `var_export`, стек вызовов, сериализацию.
10. Пара ключей подписи и проверки проверяется при старте.
11. `random_bytes` — единственный источник случайности (через `SecureRandomGenerator` и в `jwt-keygen`); ключи
    EdDSA генерирует sodium. Нет `rand`, `mt_rand`, `uniqid`.
12. Нет `eval`, `unserialize`, `call_user_func`, `new $class`, динамических вызовов по строкам из токена.
13. Access-токен не переживает сессию.
14. Ошибка в данных приложения (claims, колбэк) не тратит refresh-токен и не создаёт сессию.
15. Отзыв сессии пользователем — только через проверку владельца (`revokeSessionForSubject`).

---

## 12. Тесты

Запуск: `composer test`, PHPUnit 12, PHP 8.4, `failOnRisky` и `failOnWarning`. Покрытие строк `src/` — не ниже
95 % (`composer coverage`, нужен Xdebug); фактически 99,7 %, непокрыта одна недостижимая строка (сбой `openssl_sign`
с ключом, прошедшим проверку). Все тесты используют атрибут `#[Test]`, без префикса `test_` в имени метода.

### 12.1. Эталонные векторы (`tests/Vectors`)

| Тест | Что проверяет |
| --- | --- |
| `Rfc7515Test::appendix_a1_signature` | HS256, RFC 7515 приложение A.1: подпись проходит `Hs256::verify`; замена последнего символа payload — нет |
| `Rfc8037Test::appendix_a4_signature` | EdDSA, RFC 8037 A.4: пара строится из seed RFC, подпись `EdDsa::sign` совпадает с RFC побайтно и проходит `verify` с публичным ключом RFC |

Векторы — независимая проверка: правильный ответ посчитан не нашим кодом. `signs_and_verifies` прошёл бы, даже если
бы `sign` и `verify` ошибались одинаково.

### 12.2. Unit

| Класс теста | Что покрыто |
| --- | --- |
| `Encoding/Base64UrlTest` | round-trip случайных байтов длины 0..100; отказ на `=`, `+`, `/`, пробеле, `\n` в конце, длине `4k+1`, неканоничном хвосте |
| `Encoding/JsonTest` | кодирование без экранирования `/` и юникода; отказ на неверном JSON, не-объекте, глубине больше 16 |
| `Random/UlidTest` | время и случайная часть кодируются по спецификации (известное значение), формат и уникальность |
| `Algorithm/AlgorithmTest` | подпись и проверка для EdDSA, HS256, RS256; ключ другого алгоритма → `InvalidKeyException`; `none` не поддерживается |
| `Key/KeyTest` | неверные ключи (длины, короткий секрет, слабый RSA, не RSA, битый PEM, путь к файлу, неверный `kid`); загрузка из base64; дампы (`var_dump`, `print_r`, `var_export`, `json_encode`) без материала; `serialize` бросает; `KeySet`: поиск по `kid`, нет парного ключа, другой алгоритм, **не пара**, дубль `kid` |
| `Jwt/JwtDecoderTest` (50 прогонов) | валидный токен, `aud` списком, длиннее лимита, неверная структура (с проверкой сообщения: 2, 4, 5 частей, лишняя точка, пустая строка), мусор вокруг токена (`Bearer `, пробел, `\n`, `..`), пустая подпись, лишние поля заголовка, `alg: none`, `alg` не строка, `typ`, `kid` не строка, неизвестный `kid`, подмена алгоритма при разрешённом HS256, подпись другого ключа, подпись до payload, отсутствие каждого обязательного claim, типы claims (`exp` строкой и float, `nbf: null`, пустые и числовые строки, `aud`), чужие `iss`/`aud`, граница `exp + leeway`, `nbf`/`iat` в будущем на границе leeway |
| `Token/TokenServiceConfigTest` | каждое ограничение раздела 8.1 и граничные значения |
| `Token/RefreshTokenTest` | дамп не содержит секрет |
| `Session/InMemorySessionStoreTest` | контрактный набор 12.3 на `InMemorySessionStore` |

`TokenServiceTest` (31 тест):

| Группа | Тесты |
| --- | --- |
| Выпуск | claims соответствуют 8.6; refresh формата `rt1.<sid>.<secret>`, в хранилище хеш, а не секрет; дамп пары без токенов; неверные custom claims не создают сессию; пустой subject |
| Refresh | ротация и обновление custom claims через колбэк; неверные claims не тратят токен; повтор через 5 секунд — `already_rotated`, сессия жива; повтор через 10 и 11 секунд — `reused`, сессия отозвана, новый токен тоже не работает; просроченный токен; абсолютный срок сессии (refresh каждые 20 дней, последний токен обрезан до `absoluteExpiresAt`, на 90-й день `session_expired`); неверный формат; неизвестный секрет при существующем `sid` не отзывает сессию; свой секрет с чужим `sid` не работает ни для `refresh`, ни для `revokeSessionByRefreshToken` |
| Ревью | колбэк не вызывается для поддельного, обменянного и истёкшего токена и для отозванной сессии; параллельный refresh или выход во время колбэка ловит `rotate`; обменянный токен после выхода — `session_revoked`; access-токен не переживает сессию; данные не в UTF-8 и `INF` отклоняются без побочных эффектов; слишком длинный access-токен не выдаётся; `revokeSessionForSubject` (чужая, несуществующая, своя, повторно); истёкшие сессии не показываются и не считаются |
| Проверка и отзыв | отозванная сессия отклоняется только с checker; выход по refresh-токену; `revokeAllSessions(except: X)`; токен не `access` или без нормального `sid` |
| Ключи | алгоритм активного ключа обязан быть разрешён; плановая ротация (старый access принимается, refresh работает); утечка ключа (старый ключ удалён: старый access — `unknown_key`, refresh работает); полный путь через `TokenService` на HS256 и RS256 |
| Коды | `reason()` всех 17 исключений стабильны |

### 12.3. Контрактный набор для хранилищ

`tests/Support/SessionStoreContractTests.php` — **трейт** с тестами,
`tests/Support/SessionStoreContractTest.php` — абстрактный `TestCase`, подключающий трейт. Реализация обязана
определить `abstract protected function createStore(): SessionStoreInterface`; может переопределить
`sessionMetadata(): array` (по умолчанию `['platform' => 'ios']`), если хранилище требует определённых метаданных.

Тесты (11): создание сессии и первого токена (все поля, включая `lastUsedAt`, `expiresAt` и `tokenHash` найденной записи: по нему `refresh()` вызывает `rotate()`); неизвестные сессия и
токен; успешный `rotate` (пометка старого токена, новый токен, продление сессии: `lastUsedAt`, `expiresAt`, при
неизменных `createdAt` и `absoluteExpiresAt`); неизвестный токен; отозванная сессия; **порядок проверок**
(отозванная сессия важнее обменянного и истёкшего токена); обменянный токен ничего не меняет; истёкший токен ничего
не меняет; первая причина отзыва сохраняется; `revokeAllForSubject` пропускает исключённую, отозванную, истёкшую и
чужую сессии и возвращает точное число; `listActiveSessions` пропускает отозванные, истёкшие (граница ровно
`expiresAt`) и чужие сессии и видит продлённую.

Тесты используют субъекты `'1'` и `'2'` — при внешнем ключе на пользователей они должны существовать.

Подключение в приложении:

```json
"autoload-dev": {
    "psr-4": {
        "FilmHelper\\JwtAuth\\Tests\\Support\\": "vendor/filmhelper/jwt-auth/tests/Support/"
    }
}
```

Наследовать `SessionStoreContractTest` или, если тест должен наследовать базовый `TestCase` приложения (например,
Laravel, поднимающий фреймворк), подключить трейт `SessionStoreContractTests`. Имена методов трейта не пересекаются с
методами Laravel Testing и PHPUnit `TestCase`.

---

## 13. Подключение в монолит (делается в F03)

```json
"repositories": [
    { "type": "vcs", "url": "git@github.com:FilmHeplerApp/jwt-auth.git" }
],
"require": {
    "filmhelper/jwt-auth": "^1.0"
}
```

Docker-сборка монолита должна иметь доступ к приватному репозиторию (deploy key или токен в `auth.json`, не
коммитить).

Что делает монолит:

1. `config/jwt.php` — читает переменные из 5.4, issuer `filmhelper-api`, audience `filmhelper-mobile`, TTL.
2. `AuthServiceProvider` — собирает `KeySet` через `KeyLoader` и регистрирует `TokenService` синглтоном.
3. `PostgresSessionStore implements SessionStoreInterface` — по контракту 7.3 со всеми дополнительными
   требованиями; проходит контрактный набор 12.3.
4. `SessionStateChecker` через Redis; кеш сбрасывается внутри `revokeSession()`/`revokeAllForSubject()` хранилища.
5. Уборка: токены удаляются только вместе с сессиями, у которых прошёл `absolute_expires_at`.
6. `refresh()` — вне транзакций; custom claims через колбэк, пользователь загружается по `$session->subject`.
7. `DELETE /auth/sessions/{id}` — через `revokeSessionForSubject()`, `false` → 404.
8. `GET /auth/sessions` — `listActiveSessions()`, поля `created_at`, `last_used_at` из `Session`, `device_name`,
   `platform`, `app_version` из `metadata`, `is_current` — сравнение с `sid` текущего access-токена.
9. `POST /auth/logout-all` — `revokeAllSessions()`, число → `revoked_sessions`.
10. Ошибки — по `reason()`; `InvalidArgumentException` из `issue`/`refresh` — ошибка сервера (500), а не клиента.
11. Решить, как клиент узнаёт, что access-токен с удалённым ключом (`unknown_key`) нужно обновить, а не отправлять на
    вход (5.6). Сейчас ТЗ F03 переводит `unknown_key` в `AUTH_TOKEN_INVALID`, а refresh клиент вызывает только на
    `AUTH_TOKEN_EXPIRED`: при смене ключа после утечки разлогинятся все.

---

## 14. Критерии приёмки

- `composer validate --strict` проходит, в `require` только PHP и расширения.
- Все тесты раздела 12 проходят на PHP 8.4; покрытие строк `src/` не ниже 95 %.
- Pint по `pint.json` без замечаний.
- README содержит: установку, пример `issue`/`refresh`/`validateAccessToken`/списка и отзыва сессий, генерацию
  ключей, переменные окружения, процедуру ротации и действия при утечке ключа, требования к реализации
  `SessionStoreInterface`, подключение контрактных тестов, локальную разработку.
- Тег `v1.0.0` — после вливания ветки в `main`; в CHANGELOG у версии 1.0.0 появляется дата.

---

## 15. Отличия от исходного ТЗ F02

| Тема | Исходное ТЗ | Реализовано | Почему |
| --- | --- | --- | --- |
| Комментарии | Без комментариев (правило 4 монолита) | phpDoc на английском в публичном API | Подсказки IDE — документация для пользователей пакета |
| Контрактные тесты | Абстрактный `SessionStoreContractTest` | Трейт `SessionStoreContractTests` + абстрактный класс | Монолиту нужен свой базовый `TestCase` Laravel |
| Сессия | `id`, `subject`, `createdAt`, `absoluteExpiresAt`, `revokedAt`, `revokeReason`, `metadata` | Плюс `lastUsedAt`, `expiresAt`, метод `isActiveAt()` | `last_used_at` в API; мёртвые сессии не должны считаться активными |
| `rotate` | Обмен токена | Плюс продление сессии в той же транзакции | Атомарность `expiresAt`/`lastUsedAt` |
| Активные сессии | «Не отозваны и не достигли `absoluteExpiresAt`» | «Не отозваны и не истёк текущий refresh-токен» | Сессия без возможности refresh не активна |
| `revokeAllForSubject` | Все неотозванные | Только активные | Точное `revoked_sessions` |
| `refresh` | `refresh(string, array $customClaims)` | `refresh(string, ?Closure $customClaims)` | Пользователь грузится только после проверки секрета |
| Проверка `sid` | Нет | `record.sessionId === sid` | Иначе захват чужой сессии своим секретом |
| Порядок в `refresh` | Claims не регламентированы | Claims, подпись и длина — до `rotate`; отозванная сессия — до колбэка | Ошибки приложения не тратят токен |
| Срок access | `now + accessTtl` | `min(now + accessTtl, absoluteExpiresAt)` | Access не переживает сессию |
| Длина access | Проверяется только при чтении | Проверяется и при выпуске | Нельзя выдать токен, который сервис не примет |
| JSON-ошибки claims | Не описаны | `InvalidArgumentException` | Битая UTF-8 и `INF` давали `JsonException` |
| `KeySet` | `kid` и алгоритм | Плюс пробная подпись | Несовпадающая пара ключей при ручной ротации |
| Отзыв пользователем | `revokeSession($id)` | Плюс `revokeSessionForSubject()` | Защита от IDOR |
| Защита ключей | `__debugInfo`, `__serialize` | Плюс `SensitiveParameterValue`, `#[SensitiveParameter]` | `var_export` и VarDumper обходят `__debugInfo` |
| `jwt-keygen` | Печатает переменные | Плюс общий `try`/`catch`, вывод одним `echo` | Не портить `.env` при сбое |
| Требования к хранилищу | Атомарный `rotate` | Плюс хранение обменянных записей, сброс кеша checker внутри хранилища | Иначе теряется обнаружение кражи и мгновенный отзыв |
| README | Конкретные `filmhelper-api`, адрес репозитория | Абстрактные имена, `<organization>` | Пакет не привязан к одному приложению |

---

## 16. Открытые вопросы

1. **Потерянный ответ на refresh.** Если сервер обменял токен, а ответ не дошёл до клиента, повтор получит
   `already_rotated`, но сохранённой новой пары у клиента нет — пользователю придётся войти заново. Так задано ТЗ;
   возможное решение — в окне grace повторно отдавать ту же новую пару (нужно хранить её или уметь перевыпускать).
2. **Общий базовый класс ключей.** `SigningKey` и `VerificationKey` почти совпадают; общий код можно вынести в
   абстрактный класс.
3. **`var_export` для `TokenPair` и `RefreshToken`.** `__debugInfo` их не защищает; при необходимости — хранить
   токены в `SensitiveParameterValue`, как ключи.
4. **Имя вендора.** Если пакет будет использоваться вне FilmHelper, переименовать вендора и namespace лучше до тега
   `v1.0.0`; после — только мажорной версией.
5. **Проверка токенов в других сервисах** (например, Recommendation Service из TZ 5.8). EdDSA уже подходит:
   другому сервису достаточно `JwtDecoder`, `KeySet` с публичным ключом и `ValidationRules`.
6. **`unknown_key` в монолите** — см. раздел 13, пункт 11.
7. **Синхронизация с ТЗ монолита.** ТЗ F02 и F03 в монолите не отражают изменения раздела 15 (сигнатура `refresh`,
   поля `Session`, `revokeSessionForSubject`); их стоит обновить или сослаться на этот документ.
