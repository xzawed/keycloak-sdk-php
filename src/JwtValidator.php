<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

use Firebase\JWT\BeforeValidException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT as FbJwt;
use Firebase\JWT\Key;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Exception\SanitizedCause;
use Xzawed\Keycloak\Exception\TokenValidationError;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\Token\ValidatedToken;

/**
 * Self-hardened JWT validator: enforces the RS256 algorithm pin (the header is not trusted) · none/unsigned rejection ·
 * exact iss match · aud membership check · required exp · nbf · clock skew · DoS-safe JWKS (JwksStore).
 * firebase/php-jwt is used only as the signature/exp/nbf verification primitive; the up-front alg pin, iss and aud are
 * enforced by this class.
 */
final class JwtValidator
{
    /**
     * Byte cap on an incoming JWT — past it, the token is rejected **before any splitting or decoding**.
     *
     * This path splits the token and json_decodes the header and payload before it looks at the signature. Without a cap, a
     * header carrying a deeply nested JSON array allocated about 167 B per token byte, and a single 768 KiB token ended the
     * request with a fatal OOM under the default `memory_limit` of 128M (a wide array: about 95 B · 1.5 MiB, measured). An
     * attacker-triggered fatal OOM error is the trigger of PHP2Shell (CVE-2026-109618 · CVE-2026-109619), and even on a patched
     * PHP it is a DoS that kills the request. 256000 equals Microsoft.IdentityModel's `DefaultMaximumTokenSizeInBytes`, which the
     * .NET SDK uses, and is about 3.9 times the longest Bearer Keycloak 26.6 accepts with its default settings (65,459 B). The
     * most expensive shape measured at this length (an array nested 500 deep, about 86 B per byte) is a little over 22 MB —
     * `JwtValidatorTest` asserts it stays below 1/4 of the default limit, so raising the cap turns that test red first.
     */
    public const JWT_MAX_BYTES = 256000;

    /**
     * 액세스 토큰이 아닌 Keycloak 토큰의 페이로드 `typ`(`org.keycloak.util.TokenUtil`) — id_token · refresh · offline ·
     * 백채널 logout · 직렬화된 id_token. 액세스 토큰은 `Bearer` · `DPoP` 다. 거부 문구에 종류를 이름 붙이는 데만 쓴다 —
     * 검사 자체는 아래 허용 목록이다.
     */
    private const NOT_ACCESS_TOKEN_TYPES = ['ID', 'Refresh', 'Offline', 'Logout', 'Serialized-ID'];

    /**
     * 액세스 토큰의 페이로드 `typ`(소문자) — Keycloak 자신의 자원 쪽 검사(`TokenVerifier.TokenTypeCheck` · `DPoPUtil`)처럼 ASCII
     * 대소문자를 무시하고 견준다(클라이언트 옵션 「use lower-case bearer type」이면 Keycloak 은 `bearer` 를 쓴다).
     */
    private const ACCESS_TOKEN_TYPES = ['bearer', 'dpop'];

    /** id_token 의 페이로드 `typ` — Keycloak 26.6 이 모든 id_token 에 싣는 값이고, validateIdToken() 이 받는 유일한 값이다. */
    private const ID_TOKEN_TYPE = 'ID';

    /**
     * The signature algorithms this validator verifies with a public JWK, exactly cased — what `KeycloakConfig` accepts in
     * `signatureAlgorithms`. It is php-jwt's own `JWT::$supported_algs` minus `none` and every `HS*` (a JWKS holds public
     * keys only), and minus the two this installation cannot verify: `PS256` needs phpseclib (php-jwt's suggest — without it
     * every PS256 token was refused, measured) and `EdDSA` needs ext-sodium.
     *
     * @internal read by KeycloakConfig; not part of the public API
     *
     * @return list<string>
     */
    public static function verifiableSignatureAlgorithms(): array
    {
        $algorithms = [];
        foreach (array_keys(FbJwt::$supported_algs) as $alg) {
            $unverifiable = $alg === 'none' || str_starts_with($alg, 'HS')
                || ($alg === 'PS256' && !class_exists('\\phpseclib4\\Crypt\\RSA') && !class_exists('\\phpseclib3\\Crypt\\RSA'))
                || ($alg === 'EdDSA' && !\function_exists('sodium_crypto_sign_verify_detached'));
            if (!$unverifiable) {
                $algorithms[] = $alg;
            }
        }

        return $algorithms;
    }

    /**
     * 읽은 키 — `"{alg}\0{kid}"` → [그 JWK, firebase Key]. ⚠️ `JWK::parseKey` 는 RSA 키 하나에 PEM 조립 + openssl 적재로
     * 수백 µs 다(실측 ≈ 320 µs — 서명 검증보다 크다). 같은 JWK 를 다시 받으면 다시 읽지 않는다. 판정은 JWK 배열 전체의
     * 같음이라 회전 · 재조회로 내용이 바뀐 키는 다시 읽는다. 담기는 kid 는 JWKS 에 실재하는 것뿐이고(못 찾으면 그 전에
     * 거부), 상한에 닿으면 비운다.
     *
     * @var array<string, array{0: array<mixed>, 1: Key}>
     */
    private array $parsedKeys = [];

    private const PARSED_KEYS_MAX = 16;

    public function __construct(
        private readonly KeycloakConfig $config,
        private readonly OidcEndpoints $endpoints,
        private readonly JwksStore $jwks,
    ) {}

    /**
     * Validates an access token — the expected aud is `expectedAudience` (when set), otherwise `clientId`. It is accepted
     * only when its payload `typ` is `Bearer` or `DPoP`, ignoring ASCII case — the access-token types Keycloak writes.
     * Another Keycloak kind — an id_token (`ID`), `Refresh`, `Offline`, `Logout` or `Serialized-ID` — is refused by name;
     * anything else, a missing `typ` included, is refused without quoting it.
     */
    public function validate(#[\SensitiveParameter] string $jwt): ValidatedToken
    {
        // 정확히 "" 는 미설정과 같다(아홉 언어 계약) — 공백만인 값은 그대로 쓴다.
        $audience = $this->config->expectedAudience;
        $validated = $this->verify($jwt, $audience === null || $audience === '' ? $this->config->clientId : $audience);
        // 토큰 종류 — Keycloak 자신의 허용 목록(validateIdToken() 은 "ID" 하나만 받는다). 다섯 종류는 이름을 단 문구로 — 값을
        // 인용해도 된다, 다섯 상수 중 하나다(대소문자까지 정확히 견준다). 그 밖(없음 · 문자열 아님 · 다른 값)은 typ 를 싣지 않는
        // 상수 문구로 — 다섯 밖의 typ 는 토큰을 만든 쪽이 고른 값이다. 이 거부 목록만 있던 동안 typ 가 없는 realm 서명 토큰
        // (JARM 인가 응답 JWT)이 받혔다. strtolower 는 PHP 8.2 부터 로캘과 무관하게 ASCII 만 바꾼다.
        $typ = $validated->claims['typ'] ?? null;
        if (\is_string($typ) && \in_array($typ, self::NOT_ACCESS_TOKEN_TYPES, true)) {
            throw new TokenValidationError(sprintf('not an access token (typ "%s")', $typ));
        }
        if (!\is_string($typ) || !\in_array(strtolower($typ), self::ACCESS_TOKEN_TYPES, true)) {
            throw new TokenValidationError('not an access token (typ is not Bearer or DPoP)');
        }

        return $validated;
    }

    /**
     * Validates an id_token — its aud must contain `$clientId` (OIDC Core §2 · §3.1.3.7: an id_token's aud is the client
     * that requested it). `expectedAudience` is **not consulted** — that is an access token's resource-server restriction
     * (RFC 9700 §2.3). The rest (alg pin · kid · signature · required exp · clock skew · iss) is the same path as validate(),
     * and the JWKS store is the same one too. After those checks the token type is: the payload `typ` must be exactly the
     * string `ID` — what Keycloak puts on every id_token — and anything else (absent, not a string, another value or case)
     * is refused with one constant message. Then the authorized party (OIDC Core §3.1.3.7 steps 4–5): an id_token with
     * more than one audience must carry `azp`, and an `azp` that is present must be `$clientId`. Comparing the nonce is the
     * caller's job — `AuthClient::exchangeCode()` compares it after `AuthClient::validateIdToken()`, which calls this with
     * the configured client id.
     *
     * @throws KeycloakConfigError  when `$clientId` is empty
     * @throws TokenValidationError on a validation failure
     */
    public function validateIdToken(#[\SensitiveParameter] string $idToken, string $clientId): ValidatedToken
    {
        if (trim($clientId) === '') {
            // 빈 기대값은 aud [""] 인 토큰을 통과시킨다 — 비교를 무력화하는 입력은 거부한다.
            throw new KeycloakConfigError('clientId is required');
        }

        $validated = $this->verify($idToken, $clientId);
        // 토큰 종류 — id_token 경로는 정확 일치하는 허용 목록(하나)이다: typ 가 정확히 문자열 "ID" 여야 한다(aud 와 azp 가 이
        // 클라이언트인 액세스 토큰은 다른 검사를 전부 지나고, 그 typ 는 소문자 "bearer" 일 수도 있어 거부 목록이 놓친다). 문구는
        // 상수다 — typ 는 토큰을 만든 쪽이 고른 값이라 싣지 않는다(azp 도 싣지 않는다).
        if (($validated->claims['typ'] ?? null) !== self::ID_TOKEN_TYPE) {
            throw new TokenValidationError('not an id_token (typ is not "ID")');
        }
        // 권한 부여 당사자 — id_token 경로만. 액세스 토큰의 azp 는 그것을 요청한 클라이언트라 aud 와 다른 것이 정상이다.
        // azp 는 있으면(JSON null 도 있는 것이다) 문자열이고 client id 와 같아야 한다 — `!==` 라 문자열이 아니면 같지 않다.
        if (\array_key_exists('azp', $validated->claims)) {
            if ($validated->claims['azp'] !== $clientId) {
                throw new TokenValidationError('azp does not match the client id');
            }
        } else {
            $aud = $validated->claims['aud'] ?? null;
            if (\is_array($aud) && \count($aud) > 1) {
                throw new TokenValidationError('azp is required when aud has more than one value');
            }
        }

        return $validated;
    }

    /**
     * 검증 본문 — 두 공개 진입점은 기대 aud 만 다르다.
     *
     * ⚠️ `#[\SensitiveParameter]` 를 떼지 말 것 — 이 프레임은 원문 JWT 를 인자로 쥐고, 여기서 난 예외의 트레이스가 그것을
     * 찍는다(`zend.exception_ignore_args=0` · `CodeExchangeIT::assertLeaksNothing`).
     */
    private function verify(#[\SensitiveParameter] string $jwt, string $expectedAud): ValidatedToken
    {
        // (0) 길이 상한 — 아래 어느 단계든 토큰 길이에 비례해 할당하기 전에(`JWT_MAX_BYTES`).
        if (\strlen($jwt) > self::JWT_MAX_BYTES) {
            throw new TokenValidationError(sprintf('token exceeds %d bytes', self::JWT_MAX_BYTES));
        }

        // (1) 헤더 사전 게이트 — firebase 디코드 이전에 우리가 직접 첫 세그먼트를 파싱해 alg를
        // RS256로 핀하고 none/미서명/다른 alg를 즉시 거부한다. firebase의 &$headers out-param은
        // decode *안에서* 채워진다 — 헤더를 푼 직후(서명 검증 전, 넘긴 값이 null 이 아닐 때만)지만
        // decode 는 이미 키를 받으므로 키를 고르기 전의 사전 게이트로 쓸 수 없다(JwtHeadersOutParamTest).
        $header = $this->decodeHeader($jwt);
        $alg = isset($header['alg']) && is_string($header['alg']) ? $header['alg'] : null;
        // ⚠️ 거부한 alg 는 토큰이 고른 값이라 인용하지 않는다(TokenValueEchoTest). 아래 HS 분기의 alg 는 설정 목록 안의 값이다.
        if ($alg === null || !in_array($alg, $this->config->signatureAlgorithms, true)) {
            throw new TokenValidationError('algorithm not allowed');
        }
        // ⚠️ HS(대칭) 서명은 설정이 허용해도 검증하지 않는다 — 이 SDK 의 키는 JWKS(공개 문서)뿐이라 HMAC 비밀이 될 수 있는 것은
        // 공개된 값뿐이다. php-jwt 는 JWK 에 alg 가 없으면 아래에서 넘기는 기본값(토큰의 alg)을 쓰고 EC 는 PEM 문자열 · OKP 는 x 의
        // base64 문자열을 키 재료로 만들어, 그 공개 재료로 서명한 HS256 위조가 통과했다(실측 · JwtValidatorTest). oct 를 버리는
        // 키 저장소(JwksStore)와 겹치는 방어다.
        if (str_starts_with($alg, 'HS')) {
            throw new TokenValidationError(sprintf('algorithm not allowed: %s (a JWKS holds public keys only)', $alg));
        }
        $kid = isset($header['kid']) && is_string($header['kid']) && $header['kid'] !== '' ? $header['kid'] : null;
        if ($kid === null) {
            throw new TokenValidationError('missing kid');
        }
        // ⚠️ 헤더 배열은 여기서 놓는다 — firebase 가 헤더를 다시 디코드하는 동안 둘이 함께 살면 할당이 두 배다
        // (깊이 500 중첩 배열 헤더가 상한 길이에서 42 MB → 21 MB, 실측).
        unset($header);

        // (2) JWKS에서 kid로 키 조회(DoS-safe, JwksStore) → firebase Key → 서명/exp/nbf 검증(클록 스큐 적용)
        $jwk = $this->jwks->getKeyByKid($kid);
        $prevLeeway = FbJwt::$leeway;
        FbJwt::$leeway = $this->config->clockSkew;
        try {
            try {
                $key = $this->keyFor($kid, $jwk, $alg);
                $payload = FbJwt::decode($jwt, $key);
            } catch (TokenValidationError $e) {
                throw $e; // 우리 자신의 예외 — 재래핑하지 않는다.
            } catch (BeforeValidException $e) {
                // ⚠️ firebase 메시지 중 이것만 토큰의 값(nbf·iat 를 날짜로)을 인용한다 — 메시지도 원인도 싣지 않는다(TokenValueEchoTest).
                throw new TokenValidationError('token verification failed: token not yet valid');
            } catch (\Throwable $e) {
                // firebase SignatureInvalidException/ExpiredException/BeforeValidException(모두
                // \UnexpectedValueException 상속) + SPL 예외(미지원 alg·손상된 JWKS 키 등) +
                // \Error/\TypeError(예: JWK::parseKey가 배열/객체 n·e를 만나 createPemFromModulusAndExponent에
                // string 아닌 값을 넘길 때) 전부 여기로 수렴 — \Throwable 전체를 잡아야
                // "validate()를 벗어나는 firebase/SPL/Error 예외는 없다" 경계 불변식이 유지된다.
                // ⚠️ 원본을 달지 않는다 — 그 트레이스의 `JWT::decode(<원문 JWT>, …)` 인자가 토큰 전체다(실측:
                // 위조 서명 id_token 이 exchangeCode 오류의 var_dump 에 그대로 찍혔다). firebase 메시지는 입력을 인용하지 않는다
                // (BeforeValidException 만 예외 — 바로 위에서 거른다).
                throw new TokenValidationError('token verification failed: ' . $e->getMessage(), previous: SanitizedCause::of($e));
            }
        } finally {
            FbJwt::$leeway = $prevLeeway;
        }

        // (3) firebase는 서명·exp(있으면)·nbf만 검증한다 — exp 필수·iss 정확일치·aud 포함은 우리가 강제.
        $claims = self::stringKeyed((array) $payload);
        if (!isset($claims['exp'])) {
            throw new TokenValidationError('exp claim is required');
        }
        $iss = isset($claims['iss']) ? self::toStr($claims['iss']) : '';
        if ($iss !== $this->endpoints->issuer()) {
            throw new TokenValidationError('issuer mismatch');   // iss 는 토큰의 값 — 인용하지 않는다
        }
        $aud = $this->normalizeAudience($claims['aud'] ?? null);
        if (!in_array($expectedAud, $aud, true)) {
            throw new TokenValidationError(sprintf('audience does not contain %s', $expectedAud));
        }

        // (4) 매핑 — 'exp'는 위에서 존재를 이미 강제했으므로(재차 isset하면 PHPStan이 "always exists"로
        // 지적) 바로 접근한다. 'iat'는 선택 클레임이라 isset로 방어한다.
        return new ValidatedToken(
            subject: isset($claims['sub']) ? self::toStr($claims['sub']) : '',
            audience: $aud,
            issuer: $iss,
            expiresAt: self::toInt($claims['exp']),
            issuedAt: isset($claims['iat']) ? self::toInt($claims['iat']) : null,
            claims: $claims,
        );
    }

    /** @param array<mixed> $jwk */
    private function keyFor(#[\SensitiveParameter] string $kid, array $jwk, string $alg): Key
    {
        $slot = $alg . "\0" . $kid;
        $hit = $this->parsedKeys[$slot] ?? null;
        if ($hit !== null && $hit[0] === $jwk) {
            return $hit[1];
        }
        $key = JWK::parseKey($jwk, $alg);
        if ($key === null) {
            throw new TokenValidationError('unusable JWKS key');
        }
        if (count($this->parsedKeys) >= self::PARSED_KEYS_MAX) {
            $this->parsedKeys = [];
        }
        $this->parsedKeys[$slot] = [$jwk, $key];

        return $key;
    }

    /** @return array<string,mixed> */
    private function decodeHeader(#[\SensitiveParameter] string $jwt): array
    {
        // 점을 먼저 센다 — explode 는 조각마다 값을 하나씩 만들어, 점만으로 된 토큰이 길이의 약 25 배를 썼다(실측).
        if (substr_count($jwt, '.') !== 2) {
            throw new TokenValidationError('malformed JWT');
        }
        $parts = explode('.', $jwt);
        $decoded = json_decode(FbJwt::urlsafeB64Decode($parts[0]), true);
        if (!is_array($decoded)) {
            throw new TokenValidationError('invalid JWT header');
        }

        return self::stringKeyed($decoded);
    }

    /** @return list<string> */
    private function normalizeAudience(mixed $aud): array
    {
        if (is_string($aud)) {
            return [$aud];
        }
        if (is_array($aud)) {
            return array_values(array_map(static fn (mixed $a): string => self::toStr($a), $aud));
        }

        return [];
    }

    /** mixed 값을 문자열로 안전하게 좁힌다(신뢰된 클레임의 스칼라 값만 통과). */
    private static function toStr(mixed $v, string $default = ''): string
    {
        return match (true) {
            \is_string($v) => $v,
            \is_int($v), \is_float($v), \is_bool($v) => (string) $v,
            default => $default,
        };
    }

    /** mixed 값을 정수로 안전하게 좁힌다(신뢰할 수 없는 클레임 값은 null). */
    private static function toInt(mixed $v): ?int
    {
        return match (true) {
            \is_int($v) => $v,
            \is_float($v) => (int) $v,
            \is_string($v) && \is_numeric($v) => (int) $v,
            default => null,
        };
    }

    /**
     * json_decode(..., true)의 배열은 키 타입이 array-key(int|string)로만 추론된다(숫자문자열 키는
     * PHP가 배열 키를 int로 강제 변환하는 관용 때문). JWT 헤더/클레임의 키는 항상 문자열이므로
     * 정수 키(있다면, 비표준 클레임명)를 걸러 string-keyed로 좁힌다(T5/T6의 stringKeyed와 동일 패턴 —
     * 로컬 헬퍼로 중복 유지, 공용화는 범위 밖).
     *
     * @param array<array-key, mixed> $a
     * @return array<string, mixed>
     */
    private static function stringKeyed(array $a): array
    {
        $out = [];
        foreach ($a as $k => $v) {
            if (is_string($k)) {
                $out[$k] = $v;
            }
        }

        return $out;
    }
}
