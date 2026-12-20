<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use Firebase\JWT\JWT as FbJwt;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\Exception\TokenValidationError;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;
use Xzawed\Keycloak\Tests\Support\UncheckedSignatureAlgorithms;

final class JwtValidatorTest extends TestCase
{
    /** @var array{priv:string,jwk:array<string,mixed>} */
    private array $key;
    private string $iss = 'https://kc:8080/realms/it-realm';

    protected function setUp(): void
    {
        // RSA 키쌍 생성 + JWKS 엔트리(n,e) 구성
        $res = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($res);
        self::assertTrue(openssl_pkey_export($res, $priv));
        self::assertIsString($priv);
        $details = openssl_pkey_get_details($res);
        self::assertIsArray($details);
        $rsa = $details['rsa'];
        self::assertIsArray($rsa);
        $n = $rsa['n'];
        $e = $rsa['e'];
        self::assertIsString($n);
        self::assertIsString($e);
        $jwk = [
            'kty' => 'RSA', 'kid' => 'test-kid', 'use' => 'sig', 'alg' => 'RS256',
            'n' => rtrim(strtr(base64_encode($n), '+/', '-_'), '='),
            'e' => rtrim(strtr(base64_encode($e), '+/', '-_'), '='),
        ];
        $this->key = ['priv' => $priv, 'jwk' => $jwk];
    }

    private function validator(?string $expectedAudience = null, string $realm = 'it-realm'): JwtValidator
    {
        $cfg = new KeycloakConfig(
            serverUrl: 'https://kc:8080',
            realm: $realm,
            clientId: 'it-client',
            expectedAudience: $expectedAudience,
        );
        $f = new HttpFactory();
        $jwk = $this->key['jwk'];
        $http = new class ($jwk) implements ClientInterface {
            /** @param array<string,mixed> $jwk */
            public function __construct(private array $jwk) {}

            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                return new Response(200, [], json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
            }
        };
        $store = new JwksStore('https://kc:8080/realms/it-realm/protocol/openid-connect/certs', $http, $f);

        return new JwtValidator($cfg, new OidcEndpoints($cfg), $store);
    }

    /** @param array<string,mixed> $claims */
    private function sign(array $claims, string $alg = 'RS256', ?string $kid = 'test-kid'): string
    {
        return FbJwt::encode($claims, $this->key['priv'], $alg, $kid);
    }

    /** @param array<string,mixed> $claims */
    private function signAs(string $signer, array $claims, ?string $kid): string
    {
        $b64 = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');

        return match ($signer) {
            'rs256' => $this->sign($claims, kid: $kid),
            'none' => $b64(json_encode(['alg' => 'none', 'typ' => 'JWT', 'kid' => $kid], JSON_THROW_ON_ERROR)) . '.'
                . $b64(json_encode($claims, JSON_THROW_ON_ERROR)) . '.',
            'hs256-public-key' => FbJwt::encode($claims, $this->publicPem(), 'HS256', $kid),
            'foreign-key' => FbJwt::encode($claims, self::otherPrivateKey(), 'RS256', $kid),
            default => throw new \LogicException("unknown signer {$signer}"),
        };
    }

    private function publicPem(): string
    {
        $privateKey = openssl_pkey_get_private($this->key['priv']);
        self::assertNotFalse($privateKey);
        $details = openssl_pkey_get_details($privateKey);
        self::assertIsArray($details);
        $publicPem = $details['key'];
        self::assertIsString($publicPem);

        return $publicPem;
    }

    private static function otherPrivateKey(): string
    {
        $other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($other);
        self::assertTrue(openssl_pkey_export($other, $otherPriv));
        self::assertIsString($otherPriv);

        return $otherPriv;
    }

    /**
     * Keycloak 이 내는 모양 — azp 는 토큰을 요청한 클라이언트다. aud 가 여럿인 id_token 은 azp 가 있어야 한다(OIDC Core §3.1.3.7).
     * typ 는 액세스 토큰의 `Bearer` 다(validate() 는 Bearer · DPoP 만 받는다) — id_token 은 idTokenClaims() 가 "ID" 로 덮는다.
     *
     * @return array<string,mixed>
     */
    private function goodClaims(): array
    {
        return ['sub' => 's1', 'iss' => $this->iss, 'aud' => ['it-client', 'account'], 'azp' => 'it-client', 'typ' => 'Bearer', 'exp' => time() + 300, 'iat' => time()];
    }

    /**
     * goodClaims() 의 id_token 판 — typ "ID" 를 싣는다(Keycloak 이 모든 id_token 에 싣는 값이고, validateIdToken() 은 그 밖을
     * 거부한다 — testValidateIdTokenAcceptsOnlyTypId).
     *
     * @return array<string,mixed>
     */
    private function idTokenClaims(): array
    {
        return ['typ' => 'ID'] + $this->goodClaims();
    }

    /**
     * sub 없는 토큰도 통과하고 subject 는 '' 이다 — 부재 표현은 언어마다 갈린다(java · kotlin · python · ruby 는
     * null/None/nil, 나머지 다섯은 ""). 통일은 공개 표면 변경이라 cross-language-surface-divergence 가 소유한다.
     */
    public function testSubAbsentTokenValidatesWithEmptySubject(): void
    {
        $claims = $this->goodClaims();
        unset($claims['sub']);
        $vt = $this->validator()->validate($this->sign($claims));
        self::assertArrayNotHasKey('sub', $vt->claims);
        self::assertSame('', $vt->subject);
    }

    // 검증마다 JWK 를 다시 읽지 않는다(등록부 audit-1218-reparse) — 같은 JWK 는 같은 Key 객체, 내용이 바뀐 같은 kid 는 다시
    // 읽는다(회전 · 재조회). 두 번 검증한 뒤에도 그 kid 의 Key 는 처음 읽은 그 객체다.
    public function testJwkParsedOncePerKeyContent(): void
    {
        $v = $this->validator();
        $keyFor = new \ReflectionMethod($v, 'keyFor');
        $jwk = $this->key['jwk'];
        $first = $keyFor->invoke($v, 'test-kid', $jwk, 'RS256');
        self::assertSame($first, $keyFor->invoke($v, 'test-kid', $jwk, 'RS256'));

        $v->validate($this->sign($this->goodClaims()));
        $v->validate($this->sign($this->goodClaims()));
        self::assertSame($first, $keyFor->invoke($v, 'test-kid', $jwk, 'RS256'));

        $rotated = $jwk;
        $rotated['e'] = 'AQAB' === $jwk['e'] ? 'Aw' : 'AQAB';
        self::assertNotSame($first, $keyFor->invoke($v, 'test-kid', $rotated, 'RS256'));
    }

    public function testValidTokenPasses(): void
    {
        $vt = $this->validator()->validate($this->sign($this->goodClaims()));
        self::assertSame('s1', $vt->subject);
        self::assertContains('it-client', $vt->audience);
        self::assertSame($this->iss, $vt->issuer);
    }

    public function testRejectsNoneAlg(): void
    {
        // alg=none 토큰을 수동 구성(header.alg=none, 서명 빈값)
        $h = rtrim(strtr(base64_encode(json_encode(['alg' => 'none', 'typ' => 'JWT'], JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        $p = rtrim(strtr(base64_encode(json_encode($this->goodClaims(), JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate("$h.$p.");
    }

    public function testRejectsWrongIssuer(): void
    {
        $c = $this->goodClaims();
        $c['iss'] = 'http://evil/realms/it-realm';
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($this->sign($c));
    }

    /**
     * realm `my realm` 의 토큰에 Keycloak 이 싣는 iss 는 `/realms/my%20realm` 이다(Keycloak 26.6 실측) — 그것을 받고, 날것 realm 을
     * 끼운 iss 는 거부한다(정확 일치 규칙은 그대로다).
     */
    public function testRealmIssuerSegmentIsTheIssuerTheValidatorCompares(): void
    {
        $validator = $this->validator(realm: 'my realm');
        $keycloaks = ['iss' => 'https://kc:8080/realms/my%20realm'] + $this->goodClaims();
        $raw = ['iss' => 'https://kc:8080/realms/my realm'] + $this->goodClaims();

        self::assertSame('https://kc:8080/realms/my%20realm', $validator->validate($this->sign($keycloaks))->issuer);
        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage('issuer mismatch');
        $validator->validate($this->sign($raw));
    }

    public function testRejectsAudienceNotContainingClient(): void
    {
        $c = $this->goodClaims();
        $c['aud'] = ['other-client'];
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($this->sign($c));
    }

    public function testExpectedAudienceUnsetFallsBackToClientId(): void
    {
        // 미설정이면 종전 동작 그대로 — clientId를 담은 aud는 통과, 담지 않은 aud는 거부.
        $vt = $this->validator()->validate($this->sign($this->goodClaims()));
        self::assertContains('it-client', $vt->audience);

        $c = $this->goodClaims();
        $c['aud'] = ['my-api'];
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($this->sign($c));
    }

    public function testExpectedAudienceReplacesClientId(): void
    {
        // 설정하면 기대 aud가 그 값으로 바뀐다 — clientId만 담은 토큰은 더 이상 통과하지 않는다.
        $c = $this->goodClaims();
        $c['aud'] = ['my-api', 'account'];
        $vt = $this->validator('my-api')->validate($this->sign($c));
        self::assertContains('my-api', $vt->audience);

        $this->expectException(TokenValidationError::class);
        $this->validator('my-api')->validate($this->sign($this->goodClaims()));
    }

    public function testExpectedAudienceEmptyMeansUnset(): void
    {
        // 정확히 "" 는 미설정과 같다(아홉 언어 계약) — clientId를 담은 aud는 통과, 담지 않은 aud는 거부.
        $vt = $this->validator('')->validate($this->sign($this->goodClaims()));
        self::assertContains('it-client', $vt->audience);

        $c = $this->goodClaims();
        $c['aud'] = ['my-api'];
        $this->expectException(TokenValidationError::class);
        $this->validator('')->validate($this->sign($c));
    }

    // ── validateIdToken — id_token 의 aud 는 client id 다(OIDC Core §2·§3.1.3.7). expectedAudience 는 보지 않는다 ──

    public function testValidateIdTokenChecksTheClientIdNotTheExpectedAudience(): void
    {
        $v = $this->validator('my-api');
        $vt = $v->validateIdToken($this->sign($this->idTokenClaims()), 'it-client');   // aud [it-client, account]
        self::assertSame(['it-client', 'account'], $vt->audience);

        $c = $this->idTokenClaims();
        $c['aud'] = ['my-api'];   // 재정의 값만 — 액세스 토큰이라면 통과했을 aud
        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage('audience does not contain it-client');
        $v->validateIdToken($this->sign($c), 'it-client');
    }

    /** 대조는 넘겨받은 client id 다 — 교환을 한 클라이언트(`AuthClient` 의 설정)가 그 값을 준다. */
    public function testValidateIdTokenChecksTheClientIdItIsGiven(): void
    {
        $c = $this->idTokenClaims();
        $c['aud'] = 'web-client';
        $c['azp'] = 'web-client';
        self::assertSame(['web-client'], $this->validator()->validateIdToken($this->sign($c), 'web-client')->audience);

        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage('audience does not contain web-client');
        $this->validator()->validateIdToken($this->sign($this->idTokenClaims()), 'web-client');
    }

    public function testValidateIdTokenRefusesAnEmptyClientId(): void
    {
        $c = $this->idTokenClaims();
        $c['aud'] = [''];
        $this->expectException(KeycloakConfigError::class);
        $this->validator()->validateIdToken($this->sign($c), ' ');
    }

    /**
     * aud 만 바뀐다 — 나머지 검사는 validate() 와 같은 경로다.
     *
     * @return iterable<string, array{array<string,mixed>, string, ?string, non-empty-string}>
     */
    public static function idTokenDefects(): iterable
    {
        // [바꿀 클레임(null 은 제거 · exp 는 지금부터의 초), 서명 방식, kid, 거부 메시지 접두]
        yield 'a foreign issuer' => [['iss' => 'http://evil/realms/it-realm'], 'rs256', 'test-kid', 'issuer mismatch'];
        yield 'expired beyond the skew' => [['exp' => -60], 'rs256', 'test-kid', 'token verification failed: Expired token'];
        yield 'no exp' => [['exp' => null], 'rs256', 'test-kid', 'exp claim is required'];
        yield 'alg none' => [[], 'none', 'test-kid', 'algorithm not allowed'];
        yield 'HS256 forged with the RSA public key' => [[], 'hs256-public-key', 'test-kid', 'algorithm not allowed'];
        yield 'no kid' => [[], 'rs256', null, 'missing kid'];
        yield 'a key outside the JWKS' => [[], 'foreign-key', 'test-kid', 'token verification failed: Signature verification failed'];
    }

    /** @param array<string,mixed> $changes */
    #[DataProvider('idTokenDefects')]
    public function testValidateIdTokenKeepsEveryOtherCheck(array $changes, string $signer, ?string $kid, string $message): void
    {
        $claims = $this->idTokenClaims();
        foreach ($changes as $name => $value) {
            if ($value === null) {
                unset($claims[$name]);
            } else {
                $claims[$name] = $name === 'exp' && \is_int($value) ? time() + $value : $value;
            }
        }
        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage($message);
        $this->validator('my-api')->validateIdToken($this->signAs($signer, $claims, $kid), 'it-client');
    }

    public function testValidateIdTokenAllowsTheClockSkew(): void
    {
        $within = $this->idTokenClaims();
        $within['exp'] = time() - 10;   // 스큐 30초 안 — 위 「expired beyond the skew」와 쌍
        self::assertSame('s1', $this->validator('my-api')->validateIdToken($this->sign($within), 'it-client')->subject);
    }

    /**
     * id_token 과 액세스 토큰이 **한** JwksStore 를 쓴다 — 캐시·재조회 게이트·백오프가 하나다.
     * 대조군이 같은 http 위에 저장소를 하나 더 세워, 둘째 저장소라면 이 카운터가 셈을 보인다.
     */
    public function testValidateIdTokenAndValidateShareOneKeyStore(): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'it-realm', clientId: 'it-client', expectedAudience: 'my-api');
        $jwk = $this->key['jwk'];
        $http = new class ($jwk) implements ClientInterface {
            public int $hits = 0;

            /** @param array<string,mixed> $jwk */
            public function __construct(private array $jwk) {}

            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                ++$this->hits;

                return new Response(200, [], json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
            }
        };
        $endpoints = new OidcEndpoints($cfg);
        $v = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $http, new HttpFactory()));
        $access = $this->goodClaims();
        $access['aud'] = ['my-api'];

        $v->validateIdToken($this->sign($this->idTokenClaims()), 'it-client');
        self::assertSame(1, $http->hits);
        $v->validate($this->sign($access));
        self::assertSame(1, $http->hits, 'validate() must reuse the key store validateIdToken() warmed');

        (new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $http, new HttpFactory())))->validate($this->sign($access));
        self::assertSame(2, $http->hits, 'a second key store fetches again, and this counter sees it');
    }

    // ── 토큰 종류 — 액세스 경로(validate)만. Keycloak 은 토큰의 종류를 페이로드 `typ` 클레임에 적는다
    // (org.keycloak.util.TokenUtil): 액세스 토큰은 Bearer · DPoP, id_token 은 ID, 그 밖에 Refresh · Offline · Logout(백채널
    // 로그아웃 토큰) · Serialized-ID. 모두 realm 키로 서명되고 aud 에 이 클라이언트를 담을 수 있어, validate() 가 id_token 이나
    // 로그아웃 토큰을 액세스 토큰으로 받았다. 다섯만 거부하던 동안에는 typ 가 아예 없는 realm 서명 토큰 — JARM 인가 응답
    // JWT — 이 받혔다. 이제 Bearer · DPoP 만 받고, 다섯은 이름을 단 문구로 거부한다. ──

    /** @return iterable<string, array{string}> */
    public static function notAccessTokenTypes(): iterable
    {
        yield 'an id_token' => ['ID'];
        yield 'a refresh token' => ['Refresh'];
        yield 'an offline token' => ['Offline'];
        yield 'a back-channel logout token' => ['Logout'];
        yield 'a serialized id_token' => ['Serialized-ID'];
    }

    #[DataProvider('notAccessTokenTypes')]
    public function testValidateRefusesATokenTypedAsAnotherKind(string $typ): void
    {
        $c = $this->goodClaims();
        $c['typ'] = $typ;
        try {
            $this->validator()->validate($this->sign($c));
            self::fail("a token typed {$typ} must be refused as an access token");
        } catch (TokenValidationError $refused) {
        }
        self::assertSame(sprintf('not an access token (typ "%s")', $typ), $refused->getMessage());
        self::assertNull($refused->getPrevious());
    }

    /**
     * 액세스 경로는 Keycloak 자신의 허용 목록이다(`TokenVerifier.TokenTypeCheck` 는 equalsIgnoreCase · `DPoPUtil` 은 Bearer 와
     * DPoP) — typ 가 ASCII 대소문자를 무시하고 Bearer 나 DPoP 인 문자열일 때만 받는다. 클라이언트 옵션 「use lower-case bearer
     * type」이면 Keycloak 은 "bearer" 를 쓴다.
     *
     * @return iterable<string, array{string}>
     */
    public static function accessTokenTypes(): iterable
    {
        yield 'Bearer' => ['Bearer'];
        yield 'bearer' => ['bearer'];
        yield 'BEARER' => ['BEARER'];
        yield 'DPoP' => ['DPoP'];
        yield 'dpop' => ['dpop'];
        yield 'DPOP' => ['DPOP'];
    }

    #[DataProvider('accessTokenTypes')]
    public function testValidateAcceptsBearerOrDPoPIgnoringAsciiCase(string $typ): void
    {
        $c = $this->goodClaims();
        $c['typ'] = $typ;
        self::assertSame('s1', $this->validator()->validate($this->sign($c))->subject);
    }

    /** 다섯 밖의 typ 를 넣는 칸의 표지 — 거부 문구에 없어야 한다(그 typ 는 토큰을 만든 쪽이 고른 값이다). */
    private const TYP_CANARY = 'x-canary-typ-9V3D';

    /**
     * 그 밖은 상수 문구 하나로 거부한다 — 없음(JARM 인가 응답 JWT 는 typ 가 없다) · RFC 9068 at+jwt · 다른 문자열 · 다섯의 다른
     * 대소문자 · 정확 일치가 아닌 값 · 비ASCII 닮은꼴 · 문자열이 아닌 값.
     *
     * @return iterable<string, array{mixed, array<string,mixed>}>
     */
    public static function typsOtherThanBearerOrDPoP(): iterable
    {
        yield 'no typ' => [self::NO_TYP, []];
        yield 'a JARM authorization response (no typ)' => [self::NO_TYP, ['code' => 'c0de', 'state' => 'st4te']];
        yield 'at+jwt' => ['at+jwt', []];
        yield 'an arbitrary string' => [self::TYP_CANARY, []];
        yield 'an empty string' => ['', []];
        yield 'Bearer and a space' => ['Bearer ', []];
        yield 'a lower-case id' => ['id', []];
        yield 'Logout and a space' => ['Logout ', []];
        yield 'a fullwidth look-alike' => ['Ｂｅａｒｅｒ', []];
        yield 'null' => [null, []];
        yield 'a number' => [42, []];
        yield 'true' => [true, []];
        yield 'a list holding Bearer' => [['Bearer'], []];
        yield 'an object holding Bearer' => [['typ' => 'Bearer'], []];
    }

    /** @param array<string,mixed> $extra */
    #[DataProvider('typsOtherThanBearerOrDPoP')]
    public function testValidateRefusesATokenNotTypedBearerOrDPoP(mixed $typ, array $extra): void
    {
        $c = $extra + $this->goodClaims();
        unset($c['typ']);
        if ($typ !== self::NO_TYP) {
            $c['typ'] = $typ;
        }
        try {
            $this->validator()->validate($this->sign($c));
            self::fail('only typ Bearer or DPoP is an access token');
        } catch (TokenValidationError $refused) {
        }
        self::assertSame('not an access token (typ is not Bearer or DPoP)', $refused->getMessage());
        self::assertNull($refused->getPrevious());
        self::assertFalse(str_contains($refused->getMessage(), self::TYP_CANARY), 'the refusal quotes the token\'s typ');
    }

    /** 액세스 토큰의 azp 는 그것을 요청한 클라이언트다 — 리소스 서버가 받는 토큰은 다른 클라이언트를 담는다. 액세스 경로는 보지 않는다. */
    public function testValidateDoesNotCheckAzp(): void
    {
        $c = $this->goodClaims();
        $c['azp'] = 'frontend';
        self::assertSame('frontend', $this->validator()->validate($this->sign($c))->claims['azp']);
        unset($c['azp']);   // aud 가 여럿이고 azp 가 없다
        self::assertSame(['it-client', 'account'], $this->validator()->validate($this->sign($c))->audience);
    }

    // ── validateIdToken — 다른 검사를 모두 지난 뒤 종류(typ 가 정확히 "ID")를 보고, 그다음 권한 부여 당사자를 본다
    // (OIDC Core §3.1.3.7 4–5 단계): aud 가 여럿이면 azp 가 있어야 하고, azp 가 있으면 client id 여야 한다. ──

    /** typ 를 싣지 않는 칸의 표지 — 데이터 공급자는 null(JSON null 인 typ)과 「typ 없음」을 갈라야 한다. */
    private const NO_TYP = "\0no typ";

    /**
     * id_token 경로가 받는 typ 는 정확히 문자열 "ID" 하나다 — Keycloak 26.6 이 모든 id_token 에 싣는 값
     * (`TokenManager.AccessTokenResponseBuilder.generateIDToken`). 정확 일치하는 허용 목록(하나)이다: 액세스 토큰은
     * typ 가 소문자 "bearer" 일 수 있어(클라이언트 옵션 "use lower-case bearer type") 거부 목록이 놓친다.
     *
     * @return iterable<string, array{mixed}>
     */
    public static function typsOtherThanId(): iterable
    {
        yield 'no typ' => [self::NO_TYP];
        yield 'Bearer' => ['Bearer'];
        yield 'bearer in lower case' => ['bearer'];
        yield 'DPoP' => ['DPoP'];
        yield 'at+jwt' => ['at+jwt'];
        yield 'Refresh' => ['Refresh'];
        yield 'Offline' => ['Offline'];
        yield 'Logout' => ['Logout'];
        yield 'Serialized-ID' => ['Serialized-ID'];
        yield 'a lower-case id' => ['id'];
        yield 'ID and a space' => ['ID '];
        yield 'an empty string' => [''];
        yield 'null' => [null];
        yield 'a number' => [42];
        yield 'true' => [true];
        yield 'a list holding ID' => [['ID']];
        yield 'an object holding ID' => [['typ' => 'ID']];
    }

    /** 거부는 상수 문구 하나다 — typ 는 토큰을 만든 쪽이 고른 값이라 싣지 않는다. 클레임 실패라 원인을 달지 않는다. */
    #[DataProvider('typsOtherThanId')]
    public function testValidateIdTokenAcceptsOnlyTypId(mixed $typ): void
    {
        $c = $this->claimsWithoutAzp();
        $c['aud'] = 'it-client';
        unset($c['typ']);
        if ($typ !== self::NO_TYP) {
            $c['typ'] = $typ;
        }
        try {
            $this->validator()->validateIdToken($this->sign($c), 'it-client');
            self::fail('only typ "ID" is an id_token');
        } catch (TokenValidationError $refused) {
        }
        self::assertSame('not an id_token (typ is not "ID")', $refused->getMessage());
        self::assertNull($refused->getPrevious());
    }

    /** 종류는 다른 검사를 모두 지난 **뒤**다 — 그 실패는 typ 와 무관하게 지금의 문구 그대로 나온다. */
    public function testValidateIdTokenJudgesTypAfterTheOtherChecks(): void
    {
        $foreign = ['aud' => 'other-client', 'typ' => 'Bearer'] + $this->claimsWithoutAzp();
        $expired = ['aud' => 'it-client', 'typ' => 'Bearer', 'exp' => time() - 3600] + $this->claimsWithoutAzp();
        foreach ([[$foreign, 'audience does not contain it-client'], [$expired, 'token verification failed: Expired token']] as [$claims, $message]) {
            try {
                $this->validator()->validateIdToken($this->sign($claims), 'it-client');
                self::fail("{$message}: must be refused");
            } catch (TokenValidationError $refused) {
            }
            self::assertSame($message, $refused->getMessage());
        }
    }

    public function testValidateIdTokenAcceptsATokenTypedId(): void
    {
        $c = $this->goodClaims();
        $c['typ'] = 'ID';
        $idToken = $this->sign($c);
        self::assertSame('ID', $this->validator('my-api')->validateIdToken($idToken, 'it-client')->claims['typ']);

        // 대조 — 같은 토큰을 액세스 경로는 종류 하나로 거부한다.
        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage('not an access token (typ "ID")');
        $this->validator()->validate($idToken);
    }

    /** @return array<string,mixed> azp 를 뺀 idTokenClaims() */
    private function claimsWithoutAzp(): array
    {
        $c = $this->idTokenClaims();
        unset($c['azp']);

        return $c;
    }

    /**
     * 덮어쓸 클레임 — 없는 키는 claimsWithoutAzp() 그대로다(azp 를 적지 않은 칸은 azp 가 없다).
     *
     * @return iterable<string, array{array<string,mixed>}>
     */
    public static function authorizedPartiesOfTheClient(): iterable
    {
        yield 'one audience, no azp' => [['aud' => 'it-client']];
        yield 'a one-element aud list, no azp' => [['aud' => ['it-client']]];
        yield 'one audience, azp the client' => [['aud' => 'it-client', 'azp' => 'it-client']];
        yield 'several audiences, azp the client' => [['aud' => ['it-client', 'account'], 'azp' => 'it-client']];
    }

    /** @param array<string,mixed> $claims */
    #[DataProvider('authorizedPartiesOfTheClient')]
    public function testValidateIdTokenAcceptsTheClientAsAuthorizedParty(array $claims): void
    {
        $vt = $this->validator()->validateIdToken($this->sign($claims + $this->claimsWithoutAzp()), 'it-client');
        self::assertContains('it-client', $vt->audience);
    }

    /** @return iterable<string, array{array<string,mixed>, string}> */
    public static function authorizedPartiesOtherThanTheClient(): iterable
    {
        $mismatch = 'azp does not match the client id';
        yield 'one audience, azp another client' => [['aud' => 'it-client', 'azp' => 'someone-else'], $mismatch];
        yield 'one audience, azp the client in another case' => [['aud' => 'it-client', 'azp' => 'It-Client'], $mismatch];
        yield 'one audience, azp null' => [['aud' => 'it-client', 'azp' => null], $mismatch];
        yield 'one audience, azp a number' => [['aud' => 'it-client', 'azp' => 42], $mismatch];
        yield 'one audience, azp a list naming the client' => [['aud' => 'it-client', 'azp' => ['it-client']], $mismatch];
        yield 'several audiences, azp another client' => [['aud' => ['it-client', 'evil'], 'azp' => 'evil'], $mismatch];
        yield 'several audiences, no azp' => [['aud' => ['it-client', 'evil']], 'azp is required when aud has more than one value'];
    }

    /** @param array<string,mixed> $claims */
    #[DataProvider('authorizedPartiesOtherThanTheClient')]
    public function testValidateIdTokenRefusesAnAuthorizedPartyOtherThanTheClient(array $claims, string $reason): void
    {
        try {
            $this->validator()->validateIdToken($this->sign($claims + $this->claimsWithoutAzp()), 'it-client');
            self::fail('an id_token issued to another party must be refused');
        } catch (TokenValidationError $refused) {
        }
        self::assertSame($reason, $refused->getMessage());
        self::assertNull($refused->getPrevious());
    }

    public function testRejectsExpired(): void
    {
        $c = $this->goodClaims();
        $c['exp'] = time() - 100;
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($this->sign($c));
    }

    public function testRejectsMissingExp(): void
    {
        $c = $this->goodClaims();
        unset($c['exp']);
        $this->expectException(TokenValidationError::class);   // exp 필수
        $this->validator()->validate($this->sign($c));
    }

    public function testRejectsUnknownKid(): void
    {
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($this->sign($this->goodClaims(), kid: 'other-kid'));
    }

    // ── 릴리스 전 감사 후속: 구현만 있고 테스트가 없던 2건 ──

    /**
     * 클록 스큐 경계 — 스큐(기본 30초) 안에서 만료된 토큰은 통과하고, 밖에서 만료된 토큰은 거부된다.
     * 두 단언이 쌍이어야 의미가 있다: 통과 케이스만으로는 스큐가 무한대여도, 거부 케이스만으로는
     * 스큐가 0이어도 통과한다. 쌍이어야 `FbJwt::$leeway = config->clockSkew` 배선이 증명된다.
     * (⚠️ firebase/php-jwt의 `$leeway`는 프로세스 전역 static이라 JwtValidator가 매 검증마다
     * 재설정한다 — 다른 테스트가 남긴 값에 의존하지 않도록 두 케이스를 같은 테스트에 둔다.)
     */
    public function testClockSkewBoundaryWithinPassesBeyondRejected(): void
    {
        $within = $this->goodClaims();
        $within['exp'] = time() - 10;   // 스큐 30초 안
        self::assertSame('s1', $this->validator()->validate($this->sign($within))->subject);

        $beyond = $this->goodClaims();
        $beyond['exp'] = time() - 60;   // 스큐 30초 밖
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($this->sign($beyond));
    }

    /**
     * HS256/RS256 혼동 공격 — 공격자가 공개된 RSA 공개키를 HMAC 비밀로 삼아 HS256 토큰을 위조한다.
     * 검증기가 헤더의 alg를 믿고 키를 고르면 "공개키를 아는 사람 = 토큰을 발급할 수 있는 사람"이 된다.
     * 우리 검증기는 JWKS의 RS256 키로만 검증하므로 거부해야 한다.
     */
    public function testRejectsHs256ForgedWithRsaPublicKey(): void
    {
        $privateKey = openssl_pkey_get_private($this->key['priv']);
        self::assertNotFalse($privateKey);
        $details = openssl_pkey_get_details($privateKey);
        self::assertIsArray($details);
        $publicPem = $details['key'];
        self::assertIsString($publicPem);

        // 공개키 텍스트를 HMAC 비밀로 사용해 위조(고전 공격 벡터).
        $forged = FbJwt::encode($this->goodClaims(), $publicPem, 'HS256', 'test-kid');

        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($forged);
    }

    public function testRejectsTamperedSignature(): void
    {
        // 다른 키쌍으로 서명하되 kid는 진짜 kid를 사칭 — JWKS는 진짜 공개키를 돌려주므로
        // firebase의 openssl_verify가 실패해 SignatureInvalidException(→TokenValidationError)이어야 한다.
        $other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($other);
        self::assertTrue(openssl_pkey_export($other, $otherPriv));
        self::assertIsString($otherPriv);
        $jwt = FbJwt::encode($this->goodClaims(), $otherPriv, 'RS256', 'test-kid');
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($jwt);
    }

    public function testRejectsMissingKid(): void
    {
        $jwt = $this->sign($this->goodClaims(), kid: null);
        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage('missing kid'); // before any JWKS lookup — registry kid-missing-divergent
        $this->validator()->validate($jwt);
    }

    public function testRejectsEmptyKidAsMissing(): void
    {
        $jwt = $this->sign($this->goodClaims(), kid: '');
        self::assertStringContainsString('"kid":""', (string) base64_decode(strtr(explode('.', $jwt)[0], '-_', '+/'), true));
        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage('missing kid');
        $this->validator()->validate($jwt);
    }

    public function testRejectsMalformedJwtFormat(): void
    {
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate('not-a-jwt');
    }

    public function testRejectsInvalidHeaderEncoding(): void
    {
        $h = rtrim(strtr(base64_encode('not-json'), '+/', '-_'), '=');
        $p = rtrim(strtr(base64_encode(json_encode($this->goodClaims(), JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate("$h.$p.sig");
    }

    public function testRejectsMissingAudienceClaim(): void
    {
        $c = $this->goodClaims();
        unset($c['aud']);
        $this->expectException(TokenValidationError::class);
        $this->validator()->validate($this->sign($c));
    }

    public function testAcceptsStringAudienceContainingClient(): void
    {
        $c = $this->goodClaims();
        $c['aud'] = 'it-client'; // 단일-문자열 aud(흔한 OIDC 모양) — 정규화해 list로 담아야 한다
        $vt = $this->validator()->validate($this->sign($c));
        self::assertSame(['it-client'], $vt->audience);
    }

    public function testAcceptsNonStringScalarClaims(): void
    {
        // 일부 IdP/버전은 sub를 int, iat를 float, exp를 숫자문자열로 실어보내기도 한다 —
        // toStr/toInt의 int·float·numeric-string 강제변환 분기를 실제로 행사한다.
        $c = $this->goodClaims();
        $c['sub'] = 12345;
        $c['iat'] = (float) time();
        $c['exp'] = (string) (time() + 300);
        $vt = $this->validator()->validate($this->sign($c));
        self::assertSame('12345', $vt->subject);
        self::assertIsInt($vt->issuedAt);
        self::assertIsInt($vt->expiresAt);
    }

    /**
     * 설정이 받는 집합(JwtValidator::verifiableSignatureAlgorithms)의 모든 원소가 진짜 토큰을 검증한다 — 집합이 검증기가 실제로
     * 검증하는 것보다 넓으면(설정은 받고 모든 토큰은 거부) 여기서 운다. 키는 alg 없는 JWK 다(php-jwt 가 토큰의 alg 를 쓴다).
     */
    public function testUnsupportedSignatureAlgorithmSetMembersEachVerifyARealToken(): void
    {
        $b64u = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        // ⚠️ openssl 은 좌표의 앞 0 바이트를 떼고 돌려준다(≈ 1/256) — JWK 의 x · y 는 곡선 길이 그대로여야 하므로 채운다(CI 8.3 에서 한 번 깨졌다).
        $ec = static function (string $curve, string $crv) use ($b64u): array {
            $len = ['prime256v1' => 32, 'secp384r1' => 48, 'secp256k1' => 32][$curve];
            $k = openssl_pkey_new(['curve_name' => $curve, 'private_key_type' => OPENSSL_KEYTYPE_EC]);
            self::assertNotFalse($k);
            self::assertTrue(openssl_pkey_export($k, $priv));
            $details = openssl_pkey_get_details($k);
            self::assertIsArray($details);
            self::assertIsArray($details['ec']);
            self::assertIsString($details['ec']['x']);
            self::assertIsString($details['ec']['y']);

            $x = str_pad($details['ec']['x'], $len, "\0", STR_PAD_LEFT);
            $y = str_pad($details['ec']['y'], $len, "\0", STR_PAD_LEFT);

            return [$priv, ['kty' => 'EC', 'kid' => 'test-kid', 'crv' => $crv, 'x' => $b64u($x), 'y' => $b64u($y)]];
        };
        $rsaJwk = $this->key['jwk'];
        unset($rsaJwk['alg']);
        $verified = [];
        foreach (JwtValidator::verifiableSignatureAlgorithms() as $alg) {
            [$priv, $jwk] = match ($alg) {
                'RS256', 'RS384', 'RS512', 'PS256' => [$this->key['priv'], $rsaJwk],
                'ES256' => $ec('prime256v1', 'P-256'),
                'ES384' => $ec('secp384r1', 'P-384'),
                'ES256K' => $ec('secp256k1', 'secp256k1'),
                'EdDSA' => (static function () use ($b64u): array {
                    $pair = sodium_crypto_sign_keypair();

                    return [base64_encode(sodium_crypto_sign_secretkey($pair)),
                        ['kty' => 'OKP', 'kid' => 'test-kid', 'crv' => 'Ed25519', 'x' => $b64u(sodium_crypto_sign_publickey($pair))]];
                })(),
                default => self::fail("no signer for {$alg} — the set grew past what this test signs"),
            };
            self::assertIsString($priv);
            $cfg = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'it-realm', clientId: 'it-client', signatureAlgorithms: [$alg]);
            $http = new class ($jwk) implements ClientInterface {
                /** @param array<string,mixed> $jwk */
                public function __construct(private array $jwk) {}

                public function sendRequest(RequestInterface $r): ResponseInterface
                {
                    return new Response(200, [], json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
                }
            };
            $store = new JwksStore('https://kc:8080/realms/it-realm/protocol/openid-connect/certs', $http, new HttpFactory());
            $token = FbJwt::encode($this->goodClaims(), $priv, $alg, 'test-kid');
            $verified[$alg] = (new JwtValidator($cfg, new OidcEndpoints($cfg), $store))->validate($token)->subject;
        }
        self::assertNotSame([], $verified);
        self::assertSame(array_fill_keys(array_keys($verified), 's1'), $verified);
    }

    public function testRejectsUnsupportedJwksKeyKty(): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'it-realm', clientId: 'it-client');
        $jwk = ['kty' => 'weird', 'kid' => 'test-kid', 'alg' => 'RS256'];
        $http = new class ($jwk) implements ClientInterface {
            /** @param array<string,mixed> $jwk */
            public function __construct(private array $jwk) {}

            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                return new Response(200, [], json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
            }
        };
        $f = new HttpFactory();
        $store = new JwksStore('https://kc:8080/realms/it-realm/protocol/openid-connect/certs', $http, $f);
        $validator = new JwtValidator($cfg, new OidcEndpoints($cfg), $store);
        $this->expectException(TokenValidationError::class);
        $validator->validate($this->sign($this->goodClaims()));
    }

    /**
     * HS256 을 허용한 설정 — KeycloakConfig 는 HS* 를 생성에서 거부하므로(testUnsupportedSignatureAlgorithmIsRefusedAtConstruction)
     * 생성자를 거치지 않은 사본에 핀을 넣는다. 검증기 자신의 HS 거부(심층 방어)를 설정과 떼어 재는 자리다.
     *
     * @param list<array<string,mixed>> $keys
     */
    private function hsAllowedValidator(array $keys): JwtValidator
    {
        $cfg = UncheckedSignatureAlgorithms::on(
            new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'it-realm', clientId: 'it-client'),
            ['RS256', 'HS256'],
        );
        self::assertSame(['RS256', 'HS256'], $cfg->signatureAlgorithms);
        $http = new class ($keys) implements ClientInterface {
            /** @param list<array<string,mixed>> $keys */
            public function __construct(private array $keys) {}

            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                return new Response(200, [], json_encode(['keys' => $this->keys], JSON_THROW_ON_ERROR));
            }
        };
        $store = new JwksStore('https://kc:8080/realms/it-realm/protocol/openid-connect/certs', $http, new HttpFactory());

        return new JwtValidator($cfg, new OidcEndpoints($cfg), $store);
    }

    /**
     * ⚠️ JWKS 의 대칭(`oct`) 키는 검증 키가 아니다 — JWKS 는 공개 문서라 그 안의 대칭 키는 비밀이 아니다. HS256 을 허용한
     * 설정에서 그 키로 서명한 위조 토큰이 통과했다(등록부 jwks-oct-key-usable-with-hs · 아홉 언어 실측은 PR 본문). Keycloak 은
     * oct 를 내지 않는다. kid 없는 칸은 수정 전에도 거부됐다(이 SDK 는 kid 로만 키를 고른다) — 아홉 언어가 같은 세 모양을 잰다.
     *
     * @return iterable<string, array{array<string,string>, ?string}>
     */
    public static function octShapes(): iterable
    {
        yield 'kid · alg' => [['kid' => 'hk', 'alg' => 'HS256', 'use' => 'sig'], 'hk'];
        yield 'no alg' => [['kid' => 'hk'], 'hk'];
        yield 'no kid' => [['alg' => 'HS256', 'use' => 'sig'], null];
    }

    /** @param array<string,string> $member */
    #[DataProvider('octShapes')]
    public function testAJwksOctKeyIsNeverAVerificationKey(array $member, ?string $kid): void
    {
        $secret = random_bytes(32);
        $oct = ['kty' => 'oct', 'k' => rtrim(strtr(base64_encode($secret), '+/', '-_'), '=')] + $member;
        $validator = $this->hsAllowedValidator([$oct, $this->key['jwk']]);
        $forged = FbJwt::encode(['sub' => 'attacker'] + $this->goodClaims(), $secret, 'HS256', $kid);
        try {
            $validator->validate($forged);
            self::fail('JWKS 의 oct 키로 서명한 위조 토큰이 통과했다');
        } catch (TokenValidationError) {
            // 기대한 거부
        }
        // 대조 — 같은 키셋의 RSA 토큰은 통과한다(oct 를 버리는 것이 키셋 전체를 버리지 않는다).
        self::assertSame('s1', $validator->validate($this->sign($this->goodClaims()))->subject);
    }

    /** oct 만 있는 키셋은 쓸 수 있는 키가 없는 키셋이다 — 빈 키셋처럼 조회 실패로 닫는다. */
    public function testAJwksWithOnlyAnOctKeyHasNoUsableKeys(): void
    {
        $validator = $this->hsAllowedValidator([['kty' => 'oct', 'kid' => 'test-kid', 'k' => 'c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0']]);
        $this->expectException(KeycloakTransportError::class);
        $this->expectExceptionMessage('JWKS response contains no usable keys');
        $validator->validate($this->sign($this->goodClaims()));
    }

    /**
     * ⚠️ alg 없는 EC · OKP 공개키의 재료를 HMAC 비밀로 쓴 위조도 거부한다. php-jwt 는 JWK 에 alg 가 없으면 넘긴 기본값(SDK 가
     * 토큰의 alg 를 넘겼다)을 쓰고, EC 는 PEM 문자열 · OKP 는 x 의 base64 문자열을 키 재료로 만든다 — HS256 을 허용한 설정에서 그
     * 공개 재료로 서명한 위조가 통과했다(Grok 레그 주장 → 실측, 수정 전 둘 다 통과). 재료는 공개 값만으로 정해지므로 키 쌍이 필요
     * 없다(php-jwt 는 점을 검사하지 않는다).
     *
     * @return iterable<string, array{array<string,string>, string}>
     */
    public static function algLessPublicKeys(): iterable
    {
        $b64u = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        yield 'EC P-256' => [['kty' => 'EC', 'crv' => 'P-256', 'kid' => 'ec1', 'x' => $b64u(random_bytes(32)), 'y' => $b64u(random_bytes(32))], 'ec1'];
        yield 'OKP Ed25519' => [['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => 'ed1', 'x' => $b64u(random_bytes(32))], 'ed1'];
    }

    /** @param array<string,string> $jwk */
    #[DataProvider('algLessPublicKeys')]
    public function testAnAlgLessPublicKeyIsNeverAnHmacSecret(array $jwk, string $kid): void
    {
        $material = \Firebase\JWT\JWK::parseKey($jwk, 'HS256')?->getKeyMaterial();
        self::assertIsString($material, '전제 — php-jwt 가 이 공개키의 재료를 문자열로 만든다(아니면 이 칸은 HMAC 을 재지 않는다)');
        $forged = FbJwt::encode(['sub' => 'attacker'] + $this->goodClaims(), $material, 'HS256', $kid);
        $this->expectException(TokenValidationError::class);
        $this->hsAllowedValidator([$jwk])->validate($forged);
    }

    /**
     * 고정 — HS 를 허용해도 RSA 공개키 바이트를 HMAC 비밀로 쓴 RS→HS 혼동은 거부된다(firebase/php-jwt 의 RSA 재료는 OpenSSL 키
     * 객체라 HMAC 이 받지 않는다). 라이브러리 갱신이 이것을 바꾸면 여기서 운다.
     */
    public function testRsaPublicKeyBytesAsHmacSecretAreRejectedEvenWithHsAllowed(): void
    {
        $validator = $this->hsAllowedValidator([$this->key['jwk']]);
        $pem = $this->publicPem();
        $der = base64_decode(preg_replace('/-----[^-]+-----|\s+/', '', $pem) ?? '', true);
        self::assertIsString($der);
        foreach (['SPKI PEM' => $pem, 'SPKI DER' => $der] as $name => $secret) {
            try {
                $validator->validate(FbJwt::encode($this->goodClaims(), $secret, 'HS256', 'test-kid'));
                self::fail("RSA 공개키({$name})를 HMAC 비밀로 쓴 HS256 토큰이 통과했다");
            } catch (TokenValidationError) {
                // 기대한 거부
            }
        }
    }

    public function testMalformedJwksModulusMappedToTokenValidationError(): void
    {
        // JWKS 엔트리의 "n"이 배열(비-스칼라)이면 Firebase\JWT\JWK::parseKey가
        // createPemFromModulusAndExponent(string $n, ...)에 array를 넘겨 \TypeError를 던진다
        // (\TypeError는 \Error 상속이지 \Exception이 아니다). validate()는 이를 TokenValidationError로
        // 반드시 변환해야 한다(경계 불변식) — 진짜 키쌍으로 서명한 문법적으로 유효한 토큰을 사용해
        // 서명 검증 이전에 파싱 단계에서 \TypeError가 나는 경로를 정확히 행사한다.
        $cfg = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'it-realm', clientId: 'it-client');
        $jwk = $this->key['jwk'];
        $jwk['n'] = ['x']; // 비-스칼라 n — string 타입힌트 위반
        $http = new class ($jwk) implements ClientInterface {
            /** @param array<string,mixed> $jwk */
            public function __construct(private array $jwk) {}

            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                return new Response(200, [], json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
            }
        };
        $f = new HttpFactory();
        $store = new JwksStore('https://kc:8080/realms/it-realm/protocol/openid-connect/certs', $http, $f);
        $validator = new JwtValidator($cfg, new OidcEndpoints($cfg), $store);
        $this->expectException(TokenValidationError::class);
        $validator->validate($this->sign($this->goodClaims()));
    }

    /**
     * PHP2Shell(CVE-2026-109618 · CVE-2026-109619)은 공격자가 일으키는 OOM 치명 오류를 트리거로 쓴다 — 서명을 보기
     * 전의 이 경로가 토큰 길이에 비례해 할당하면 그 트리거가 된다. 상한이 없을 때 `bomb('header', '[0],', …)` 모양은 토큰 바이트당
     * 약 95 B 를 할당했고, 1.5 MiB 하나가 `memory_limit=128M` 에서 치명 오류로 요청을 끝냈다(실측 2026-10-27).
     */
    public function testRejectsATokenOverTheCapBeforeDecodingItOrFetchingKeys(): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'it-realm', clientId: 'it-client');
        $http = new class ($this->key['jwk']) implements ClientInterface {
            public int $hits = 0;

            /** @param array<string,mixed> $jwk */
            public function __construct(private array $jwk) {}

            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                ++$this->hits;

                return new Response(200, [], json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
            }
        };
        $store = new JwksStore('https://kc:8080/realms/it-realm/protocol/openid-connect/certs', $http, new HttpFactory());
        $validator = new JwtValidator($cfg, new OidcEndpoints($cfg), $store);
        $token = self::bomb('header', '[0],', JwtValidator::JWT_MAX_BYTES + 64);
        self::assertGreaterThan(JwtValidator::JWT_MAX_BYTES, \strlen($token));

        $peak = self::peakDuring(static function () use ($validator, $token): void {
            try {
                $validator->validate($token);
                self::fail('a token over the cap must be rejected');
            } catch (TokenValidationError $e) {
                self::assertSame(sprintf('token exceeds %d bytes', JwtValidator::JWT_MAX_BYTES), $e->getMessage());
            }
        });

        self::assertLessThan(1 << 20, $peak, 'the cap must reject before anything proportional to the token is allocated');
        self::assertSame(0, $http->hits, 'a token over the cap must not cost a JWKS request');
    }

    public function testTheCapIsInclusive(): void
    {
        $validator = $this->validator();
        $atCap = str_repeat('a', JwtValidator::JWT_MAX_BYTES - 2) . '..';

        try {
            $validator->validate($atCap);
            self::fail('garbage must be rejected');
        } catch (TokenValidationError $e) {
            self::assertSame('invalid JWT header', $e->getMessage());   // 상한이 아니라 그다음 검사가 거부했다
        }

        try {
            $validator->validate('a' . $atCap);
            self::fail('a token one byte over the cap must be rejected');
        } catch (TokenValidationError $e) {
            self::assertSame(sprintf('token exceeds %d bytes', JwtValidator::JWT_MAX_BYTES), $e->getMessage());
        }
    }

    /** @return iterable<string, array{int}> */
    public static function signedTokenLengths(): iterable
    {
        yield 'the longest bearer Keycloak 26.6 accepts by default' => [65459];   // `.claude/rules/security.md`
        yield 'the cap' => [JwtValidator::JWT_MAX_BYTES];
    }

    #[DataProvider('signedTokenLengths')]
    public function testASignedTokenUpToTheCapStillValidates(int $length): void
    {
        // 상한이 정상 토큰을 거부하지 않는다 — 클레임이 큰(그룹·역할이 많은 사용자) 진짜 서명 토큰.
        $claims = $this->goodClaims();
        $n = intdiv(($length - \strlen($this->sign($claims))) * 3, 4);
        do {
            $claims['pad'] = str_repeat('a', $n--);
            $token = $this->sign($claims);
        } while (\strlen($token) > $length);
        self::assertGreaterThan($length - 8, \strlen($token));

        self::assertSame('s1', $this->validator()->validate($token)->subject);
    }

    public function testADotsOnlyTokenIsRejectedWithoutSplittingIt(): void
    {
        // explode 는 조각마다 값을 하나씩 만든다 — 점만으로 된 상한 길이 토큰에 6.3 MB 였다(실측). 점을 먼저 센다.
        $validator = $this->validator();
        $token = str_repeat('.', JwtValidator::JWT_MAX_BYTES);

        $peak = self::peakDuring(static function () use ($validator, $token): void {
            try {
                $validator->validate($token);
                self::fail('a token of dots must be rejected');
            } catch (TokenValidationError $e) {
                self::assertSame('malformed JWT', $e->getMessage());
            }
        });

        self::assertLessThan(1 << 20, $peak, 'the dot count must be checked before explode() makes a value per segment');
    }

    /** @return iterable<string, array{string, string}> */
    public static function worstKnownShapes(): iterable
    {
        $nested = str_repeat('[', 500) . '0' . str_repeat(']', 500) . ',';   // 머리 객체 + "x" 배열 + 500 ≤ json 깊이 512

        yield 'header, a wide array of [0]' => ['header', '[0],'];
        yield 'header, arrays nested 500 deep' => ['header', $nested];
        yield 'payload, arrays nested 500 deep' => ['payload', $nested];
    }

    #[DataProvider('worstKnownShapes')]
    public function testTheWorstKnownShapesAtTheCapStayUnderAQuarterOfTheDefaultMemoryLimit(string $where, string $unit): void
    {
        // 상한이 그 근거를 지키는가 — 상한 길이의 가장 비싼 모양이 끝까지 디코드돼도 기본 `memory_limit`(128M)의 1/4 아래다.
        // 상한을 올리거나(1 MiB 였다면 헤더 [0] 모양이 약 101 MB) 사전 게이트가 디코드한 헤더를 쥔 채 firebase 를 부르면
        // (중첩 헤더가 42.7 MB) 이 시험이 먼저 빨개진다(실측 2026-10-27).
        $validator = $this->validator();
        $token = self::bomb($where, $unit, JwtValidator::JWT_MAX_BYTES);
        self::assertGreaterThan(JwtValidator::JWT_MAX_BYTES - 2048, \strlen($token));

        $peak = self::peakDuring(static function () use ($validator, $token): void {
            try {
                $validator->validate($token);
                self::fail('a forged token must be rejected');
            } catch (TokenValidationError $e) {
                self::assertStringContainsString('Signature verification failed', $e->getMessage());   // 끝까지 디코드했다
            }
        });

        self::assertLessThan(32 << 20, $peak, 'at the cap a known worst shape must stay under a quarter of the default memory_limit');
    }

    /** `$f` 를 도는 동안 늘어난 최대 메모리(바이트). */
    private static function peakDuring(callable $f): int
    {
        gc_collect_cycles();
        $before = memory_get_usage();
        memory_reset_peak_usage();
        $f();

        return memory_get_peak_usage() - $before;
    }

    /**
     * alg·kid 가 맞아 서명 검증까지 가는 폭탄 토큰 — `$unit` 을 JSON 배열 `x` 에 채워 헤더나 페이로드에 싣는다.
     * 길이는 `$len` 이하에서 가장 가깝다(한 단위만큼 모자랄 수 있다).
     */
    private static function bomb(string $where, string $unit, int $len): string
    {
        $b64 = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        $n = intdiv(intdiv($len * 3, 4), \strlen($unit));
        do {
            $x = '"x":[' . rtrim(str_repeat($unit, max(1, $n--)), ',') . ']';
            $token = $where === 'header'
                ? $b64('{"alg":"RS256","kid":"test-kid",' . $x . '}') . '.' . $b64('{}') . '.' . $b64('sig')
                : $b64('{"alg":"RS256","kid":"test-kid"}') . '.' . $b64('{' . $x . '}') . '.' . $b64('sig');
        } while (\strlen($token) > $len);

        return $token;
    }
}
