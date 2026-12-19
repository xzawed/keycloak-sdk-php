<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Admin\AdminClient;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\OidcEndpoints;

final class KeycloakConfigTest extends TestCase
{
    public function testValidConfigAndDefaults(): void
    {
        $c = new KeycloakConfig(serverUrl: 'http://kc:8080/', realm: 'it-realm', clientId: 'it-client', clientSecret: 'sec');
        self::assertSame('http://kc:8080', $c->serverUrl);   // 후행 슬래시 제거
        self::assertSame(['openid'], $c->scopes);
        self::assertSame(30, $c->clockSkew);
        self::assertSame(5.0, $c->connectTimeout);
        self::assertSame(30, $c->jwksMinRefetchSeconds);
        self::assertNull($c->expectedAudience);              // 미설정 = 기대 aud는 clientId
    }
    public function testJwksMinRefetchCustom(): void
    {
        $c = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'r', clientId: 'c', jwksMinRefetchSeconds: 120);
        self::assertSame(120, $c->jwksMinRefetchSeconds);
    }
    public function testNegativeJwksMinRefetchThrows(): void
    {
        $this->expectException(KeycloakConfigError::class);
        // 화살표 함수로 감싸 즉시 호출 — bare `new`(S1848) 없이 생성자 예외를 발생시킨다.
        (static fn (): KeycloakConfig => new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'r', clientId: 'c', jwksMinRefetchSeconds: -1))();
    }
    public function testMissingServerUrlThrows(): void
    {
        $this->expectException(KeycloakConfigError::class);
        new KeycloakConfig(serverUrl: '', realm: 'r', clientId: 'c');
    }
    public function testMissingRealmThrows(): void
    {
        $this->expectException(KeycloakConfigError::class);
        new KeycloakConfig(serverUrl: 'http://kc:8080', realm: '', clientId: 'c');
    }
    public function testMissingClientIdThrows(): void
    {
        $this->expectException(KeycloakConfigError::class);
        new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: '');
    }
    public function testScopesNormalizedToList(): void
    {
        $c = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', scopes: [0 => 'openid', 2 => 'email']);
        self::assertSame(['openid', 'email'], $c->scopes);   // array_values reindexes to a list
    }
    public function testSignatureAlgorithmsDefault(): void
    {
        $c = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c');
        self::assertSame(['RS256'], $c->signatureAlgorithms);
    }
    public function testSignatureAlgorithmsCustom(): void
    {
        $c = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', signatureAlgorithms: ['ES256', 'RS256']);
        self::assertSame(['ES256', 'RS256'], $c->signatureAlgorithms);
    }
    public function testEmptySignatureAlgorithmsThrows(): void
    {
        $this->expectException(KeycloakConfigError::class);
        $this->expectExceptionMessageMatches('/\AsignatureAlgorithms must be non-empty\z/');
        new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', signatureAlgorithms: []);
    }

    /**
     * 설정의 이름이 검증기가 공개 JWK 로 검증하는 alg 가 아니면 생성에서 거부한다(등록부 signature-algorithms-unchecked-at-config).
     * 수정 전에는 그대로 만들어지고 모든 토큰이 「algorithm not allowed」 로 거부됐다. 대소문자는 정확히 — `rs256` 은 RS256 이 아니다.
     * `none` 과 HS* 는 어느 환경에서도 집합 밖이다(JWKS 는 공개 키뿐이다). 첫 번째로 집합 밖인 이름을 문구에 싣는다.
     *
     * @return iterable<string, array{list<string>, string}>
     */
    public static function unsupportedSignatureAlgorithms(): iterable
    {
        yield 'lowercase rs256' => [['rs256'], 'rs256'];
        yield 'none' => [['none'], 'none'];
        yield 'HS256' => [['HS256'], 'HS256'];
        yield 'HS384' => [['HS384'], 'HS384'];
        yield 'HS512' => [['HS512'], 'HS512'];
        yield 'typo RS265' => [['RS265'], 'RS265'];
        yield 'ES512 (php-jwt has no ES512)' => [['ES512'], 'ES512'];
        yield 'PS384 (php-jwt has no PS384)' => [['PS384'], 'PS384'];
        yield 'empty name' => [[''], ''];
        yield 'first outside the set is named' => [['RS256', 'rs256', 'none'], 'rs256'];
        yield 'HS256 next to RS256' => [['RS256', 'HS256'], 'HS256'];
    }

    /** @param list<string> $algorithms */
    #[DataProvider('unsupportedSignatureAlgorithms')]
    public function testUnsupportedSignatureAlgorithmIsRefusedAtConstruction(array $algorithms, string $named): void
    {
        try {
            new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', signatureAlgorithms: $algorithms);
            self::fail('an unsupported signature algorithm must fail config construction');
        } catch (KeycloakConfigError $e) {
            self::assertSame('unsupported signature algorithm: ' . $named, $e->getMessage());
        }
    }

    /**
     * 집합은 php-jwt 의 `JWT::$supported_algs` 에서 `none` · HS* 를 뺀 것이고, 이 설치가 검증하지 못하는 둘은 조건부다 —
     * PS256 은 phpseclib(php-jwt 의 suggest), EdDSA 는 ext-sodium 이 있어야 검증된다(실측: 없으면 모든 PS256 토큰이
     * 「phpseclib/phpseclib is required for PS256 support」 로 거부됐다). 집합의 모든 원소는 설정이 받는다.
     */
    public function testUnsupportedSignatureAlgorithmSetIsWhatTheValidatorVerifies(): void
    {
        $expected = ['ES384', 'ES256', 'ES256K', 'RS256', 'RS384', 'RS512'];
        if (class_exists('\\phpseclib3\\Crypt\\RSA') || class_exists('\\phpseclib4\\Crypt\\RSA')) {
            $expected[] = 'PS256';
        }
        if (\function_exists('sodium_crypto_sign_verify_detached')) {
            $expected[] = 'EdDSA';
        }
        $set = JwtValidator::verifiableSignatureAlgorithms();
        self::assertEqualsCanonicalizing($expected, $set);
        foreach ($set as $alg) {
            $c = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', signatureAlgorithms: [$alg]);
            self::assertSame([$alg], $c->signatureAlgorithms);
        }
        $all = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', signatureAlgorithms: $set);
        self::assertSame($set, $all->signatureAlgorithms);
    }

    /** EdDSA 는 이 설치(ext-sodium)에서 검증되므로 받는다 — 없는 설치에서는 집합 밖이라 거부한다. */
    public function testUnsupportedSignatureAlgorithmVerdictForEdDsaFollowsSodium(): void
    {
        if (!\function_exists('sodium_crypto_sign_verify_detached')) {
            $this->expectException(KeycloakConfigError::class);
            $this->expectExceptionMessageMatches('/\Aunsupported signature algorithm: EdDSA\z/');
        }
        $c = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', signatureAlgorithms: ['EdDSA']);
        self::assertSame(['EdDSA'], $c->signatureAlgorithms);
    }
    public function testToStringMasksSecret(): void
    {
        $c = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', clientSecret: 'super-secret');
        self::assertStringNotContainsString('super-secret', (string) $c);
        self::assertStringContainsString('***', (string) $c);
    }
    /**
     * expectExceptionMessage 는 부분 일치라, 앵커로 메시지 전체를 고정한다.
     *
     * @return iterable<string, array{float}>
     */
    public static function rejectedTimeouts(): iterable
    {
        yield '0.0' => [0.0];
        yield '-1.0' => [-1.0];
        yield 'NAN' => [\NAN];
        yield 'INF' => [\INF];
    }
    #[DataProvider('rejectedTimeouts')]
    public function testRejectedConnectTimeoutThrows(float $connectTimeout): void
    {
        $this->expectException(KeycloakConfigError::class);
        $this->expectExceptionMessageMatches('/\AconnectTimeout must be > 0\z/');
        // 화살표 함수로 감싸 즉시 호출 — bare `new`(S1848) 없이 생성자 예외를 발생시킨다.
        (static fn (): KeycloakConfig => new KeycloakConfig(
            serverUrl: 'http://kc:8080',
            realm: 'r',
            clientId: 'c',
            connectTimeout: $connectTimeout,
        ))();
    }
    #[DataProvider('rejectedTimeouts')]
    public function testRejectedReadTimeoutThrows(float $readTimeout): void
    {
        $this->expectException(KeycloakConfigError::class);
        $this->expectExceptionMessageMatches('/\AreadTimeout must be > 0\z/');
        (static fn (): KeycloakConfig => new KeycloakConfig(
            serverUrl: 'http://kc:8080',
            realm: 'r',
            clientId: 'c',
            readTimeout: $readTimeout,
        ))();
    }
    public function testNegativeClockSkewThrows(): void
    {
        $this->expectException(KeycloakConfigError::class);
        $this->expectExceptionMessageMatches('/\AclockSkew must be >= 0\z/');
        (static fn (): KeycloakConfig => new KeycloakConfig(
            serverUrl: 'http://kc:8080',
            realm: 'r',
            clientId: 'c',
            clockSkew: -1,
        ))();
    }
    public function testTimeoutAndClockSkewBoundariesConstruct(): void
    {
        $c = new KeycloakConfig(
            serverUrl: 'http://kc:8080',
            realm: 'r',
            clientId: 'c',
            connectTimeout: 0.001,
            readTimeout: 0.001,
            clockSkew: 0,
        );
        self::assertSame(0.001, $c->connectTimeout);
        self::assertSame(0.001, $c->readTimeout);
        self::assertSame(0, $c->clockSkew);
    }

    private const SERVER_URL_USERINFO = [
        'http://user@kc.example.com',
        'http://user:pw@kc.example.com:8080',
        'http://@kc.example.com',
    ];
    private const SERVER_URL_EMPTY_PORT = ['http://kc.example.com:', 'http://[::1]:'];
    // 아홉 언어 공유 벡터 — 표 하나에 둔다(REFUSE 16 + userinfo 3 + 빈 포트 2 · ACCEPT 7).
    private const SERVER_URL_REFUSE = [
        ...self::SERVER_URL_USERINFO,
        ...self::SERVER_URL_EMPTY_PORT,
        'kc.example.com',
        'kc.example:8080',
        'http://kc example.com',
        'ftp://kc.example.com',
        'http:foo',
        '/relative',
        'http://',
        'http://[::1',
        'http://127.0.0.1:65536',
        'http://:8080',
        ' http://kc.example.com',
        'http://kc.example.com ',
        "http://kc.exa\tmple.com",
        'http://kc.example.com/?x=1',
        'http://kc.example.com#f',
        'http://kc.example.com:0',
    ];
    /** 받는 값 → 설정이 내놓는 serverUrl(후행 슬래시를 뗀 정규형 — 스킴 소문자). */
    private const SERVER_URL_ACCEPT = [
        'http://keycloak_server:8080' => 'http://keycloak_server:8080',
        'https://kc.example.com/auth' => 'https://kc.example.com/auth',
        'http://127.0.0.1:8080' => 'http://127.0.0.1:8080',
        'HTTP://kc.example.com' => 'http://kc.example.com',
        'https://kc.example.com////' => 'https://kc.example.com',
        'http://127.0.0.1:65535' => 'http://127.0.0.1:65535',
        'http://[::1]:8080' => 'http://[::1]:8080',
    ];
    /** Keycloak 26.6 의 iss 는 스킴 소문자 · 기본 포트 없이 · 앞 0 없이 쓰고 host 대소문자는 지킨다(실측). realm `r` 의 issuer. */
    private const SERVER_URL_CANONICAL = [
        'HTTP://kc.example.com' => 'http://kc.example.com/realms/r',
        'Https://KC.example.com:443/auth/' => 'https://KC.example.com/auth/realms/r',
        'http://kc.example.com:80' => 'http://kc.example.com/realms/r',
        'https://kc.example.com:443' => 'https://kc.example.com/realms/r',
        'http://kc.example.com:443' => 'http://kc.example.com:443/realms/r',
        'https://kc.example.com:80' => 'https://kc.example.com:80/realms/r',
        'http://kc.example.com:080' => 'http://kc.example.com/realms/r',
        'http://kc.example.com:08080' => 'http://kc.example.com:8080/realms/r',
        'http://KC.Example.COM:8080' => 'http://KC.Example.COM:8080/realms/r',
        'http://[::1]:80' => 'http://[::1]/realms/r',
        'http://[::1]:8080/' => 'http://[::1]:8080/realms/r',
        'HTTP://kc.example.com:80/auth' => 'http://kc.example.com/auth/realms/r',
        'http://kc.example.com:8080/Auth' => 'http://kc.example.com:8080/Auth/realms/r',
    ];
    /** 포트 글자 — 앞 0 은 길이와 무관하게 떼고 받는다(여덟 언어 실측과 같은 A/R · 정규형). */
    private const SERVER_URL_PORT_ACCEPT = [
        'http://kc:018090' => 'http://kc:18090',
        'http://kc:0000080' => 'http://kc',
        'https://kc:000443' => 'https://kc',
        'http://kc:00000000000000000000080' => 'http://kc',
        'http://kc:000000000000000000018090' => 'http://kc:18090',
        'http://kc:065535' => 'http://kc:65535',
        'http://[::1]:018090' => 'http://[::1]:18090',
    ];
    /** ASCII 숫자가 아니거나 1–65535 밖인 포트 글자 — 사유는 전부 `port out of range`. */
    private const SERVER_URL_PORT_REFUSE = [
        'http://kc:8a',
        'http://kc:+80',
        'http://kc:-80',
        'http://kc:99999999999999999999',
        'http://kc:0',
        'http://kc:00',
        'http://kc:65536',
        'http://[::1]:8a',
        "http://kc:\u{0668}\u{0660}",   // 아랍-인도 숫자 ٨٠
        "http://kc:\u{FF18}\u{FF10}",   // 전각 숫자 ８０
    ];
    private const SERVER_URL_ERROR_PREFIX = 'serverUrl must be an absolute http(s) URL: ';

    /** @return iterable<string, array{string, string}> */
    public static function portAcceptServerUrls(): iterable
    {
        foreach (self::SERVER_URL_PORT_ACCEPT as $url => $exposed) {
            yield $url => [$url, $exposed];
        }
    }

    #[DataProvider('portAcceptServerUrls')]
    public function testConfigServerUrlPortTextZeroPaddedAccepted(string $url, string $exposed): void
    {
        self::assertSame($exposed, (new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c'))->serverUrl);
    }

    /** @return iterable<string, array{string}> */
    public static function portRefuseServerUrls(): iterable
    {
        foreach (self::SERVER_URL_PORT_REFUSE as $url) {
            yield $url => [$url];
        }
    }

    #[DataProvider('portRefuseServerUrls')]
    public function testConfigServerUrlPortTextRefused(string $url): void
    {
        try {
            $c = new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c');
            self::fail('serverUrl must be refused, accepted as ' . $c->serverUrl);
        } catch (KeycloakConfigError $e) {
            // 정해진 문구 그대로 — 입력 조각이 끼어들 자리가 없다.
            self::assertSame(self::SERVER_URL_ERROR_PREFIX . 'port out of range', $e->getMessage());
            self::assertStringNotContainsString($url, $e->getMessage());
            self::assertNull($e->getPrevious());
        }
    }

    public function testConfigServerUrlVectors(): void
    {
        foreach (self::SERVER_URL_REFUSE as $url) {
            try {
                (static fn (): KeycloakConfig => new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c'))();
                self::fail('serverUrl must be refused: ' . json_encode($url, JSON_THROW_ON_ERROR));
            } catch (KeycloakConfigError $e) {
                self::assertStringStartsWith(self::SERVER_URL_ERROR_PREFIX, $e->getMessage(), $url);
                self::assertStringNotContainsString($url, $e->getMessage());
                self::assertNull($e->getPrevious(), $url);
            }
        }
        foreach (self::SERVER_URL_ACCEPT as $url => $exposed) {
            $c = new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c');
            self::assertSame($exposed, $c->serverUrl);
        }
    }

    /** @return iterable<string, array{string, string}> */
    public static function canonicalServerUrls(): iterable
    {
        foreach (self::SERVER_URL_CANONICAL as $url => $issuer) {
            yield $url => [$url, $issuer];
        }
    }

    #[DataProvider('canonicalServerUrls')]
    public function testConfigServerUrlCanonicalIssuer(string $url, string $issuer): void
    {
        $e = new OidcEndpoints(new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c'));
        self::assertSame($issuer, $e->issuer());
        self::assertSame($issuer . '/protocol/openid-connect/token', $e->token());
        self::assertSame($issuer . '/protocol/openid-connect/certs', $e->jwks());
    }

    public function testConfigServerUrlCanonicalTokenEndpointAdminBaseAndAuthorizationUrl(): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'Https://KC.example.com:443/auth/', realm: 'r', clientId: 'c', clientSecret: 's');
        self::assertSame('https://KC.example.com/auth', $cfg->serverUrl);
        self::assertSame('https://KC.example.com/auth/realms/r/protocol/openid-connect/token', (new OidcEndpoints($cfg))->token());
        // admin 기반 URL — fschmtt 가 부여 URL(`{base}/realms/{realm}/protocol/openid-connect/token`)과 REST 경로를 여기서 잇는다.
        self::assertSame('https://KC.example.com/auth', (new AdminClient($cfg))->raw()->getBaseUrl());
        // auth 레인 — league 프로바이더가 `authServerUrl` 로 조립하는 인가 URL.
        $url = KeycloakClient::create($cfg)->auth()->createAuthorizationRequest('https://app/cb')->url;
        self::assertStringStartsWith('https://KC.example.com/auth/realms/r/protocol/openid-connect/auth?', $url);
    }

    /** @return iterable<string, array{string}> */
    public static function userinfoServerUrls(): iterable
    {
        foreach (self::SERVER_URL_USERINFO as $url) {
            yield $url => [$url];
        }
    }

    #[DataProvider('userinfoServerUrls')]
    public function testConfigServerUrlCanonicalUserinfoRefused(string $url): void
    {
        try {
            (static fn (): KeycloakConfig => new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c'))();
            self::fail('userinfo must be refused');
        } catch (KeycloakConfigError $e) {
            self::assertSame(self::SERVER_URL_ERROR_PREFIX . 'userinfo not allowed', $e->getMessage());
            // 정해진 사유 낱말 `userinfo` 가 `user` 를 품으므로 그것을 뺀 나머지에서 입력 조각을 찾는다.
            $rest = str_replace('userinfo', '', $e->getMessage());
            self::assertStringNotContainsString('user', $rest);
            self::assertStringNotContainsString('pw', $rest);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function emptyPortServerUrls(): iterable
    {
        foreach (self::SERVER_URL_EMPTY_PORT as $url) {
            yield $url => [$url];
        }
    }

    #[DataProvider('emptyPortServerUrls')]
    public function testConfigServerUrlCanonicalEmptyPortRefusedLikePortZero(string $url): void
    {
        $message = static function (string $u): string {
            try {
                return 'accepted as ' . (new KeycloakConfig(serverUrl: $u, realm: 'r', clientId: 'c'))->serverUrl;
            } catch (KeycloakConfigError $e) {
                return $e->getMessage();
            }
        };
        self::assertSame($message('http://kc.example.com:0'), $message($url));
        self::assertSame(self::SERVER_URL_ERROR_PREFIX . 'port out of range', $message($url));
    }

    /** 포트 글자를 고쳐 Guzzle 에 넘기는 길이 닫히지 않은 괄호 · 콜론 둘을 받아 주지 않는다. */
    public function testConfigServerUrlPortTextRewriteKeepsUnparseable(): void
    {
        foreach (['http://[::1', 'http://[::1:018090', 'http://kc:80:090', 'http://:080'] as $url) {
            try {
                $c = new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c');
                self::fail($url . ' must be refused, accepted as ' . $c->serverUrl);
            } catch (KeycloakConfigError $e) {
                self::assertSame(self::SERVER_URL_ERROR_PREFIX . 'unparseable', $e->getMessage(), $url);
            }
        }
    }

    /** 공유 표 밖 — Guzzle Uri 가 받는 빈 괄호 host 도 host 가 없는 것이다. */
    public function testConfigServerUrlEmptyBracketedHostRefused(): void
    {
        $this->expectException(KeycloakConfigError::class);
        $this->expectExceptionMessageMatches('/\AserverUrl must be an absolute http\(s\) URL: missing host\z/');
        (static fn (): KeycloakConfig => new KeycloakConfig(serverUrl: 'http://[]:8080', realm: 'r', clientId: 'c'))();
    }

    /** @return iterable<string, array{string}> */
    public static function dotSegmentRealms(): iterable
    {
        yield 'single dot' => ['.'];
        yield 'double dot' => ['..'];
    }

    #[DataProvider('dotSegmentRealms')]
    public function testConfigRealmDotSegmentRejected(string $realm): void
    {
        try {
            (static fn (): KeycloakConfig => new KeycloakConfig(serverUrl: 'https://kc:8080', realm: $realm, clientId: 'c'))();
            self::fail('a realm of "." or ".." must be rejected at config time');
        } catch (KeycloakConfigError $e) {
            self::assertStringContainsString('cannot be "." or ".."', $e->getMessage());
        }
    }

    /** @return iterable<string, array{string}> */
    public static function nonDotSegmentRealms(): iterable
    {
        yield 'encoded dots' => ['%2e%2e'];
        yield 'slash' => ['a/b'];
        yield 'three dots' => ['...'];
        yield 'plain' => ['myrealm'];
    }

    #[DataProvider('nonDotSegmentRealms')]
    public function testConfigRealmDotSegmentLookalikesStillAccepted(string $realm): void
    {
        $c = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: $realm, clientId: 'c');
        self::assertSame($realm, $c->realm);
    }
}
