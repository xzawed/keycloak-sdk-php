<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use Firebase\JWT\JWT as FbJwt;
use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\AuthClient;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Exception\TokenValidationError;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;
use Xzawed\Keycloak\Token\TokenSet;

/**
 * Keycloak 이 프록시 뒤에 있으면 브라우저가 쓰는 공개 URL(= 토큰 `iss`)과 백엔드가 부르는 내부 URL 이 갈린다(등록부
 * public-internal-url-split-absent — Keycloak 26.6 실측: `--hostname` · realm `frontendUrl` 아래 iss 는 공개 URL, 그랜트 ·
 * introspection · 백채널 로그아웃 · JWKS 는 내부 URL 에서 성공한다). `frontendUrl` 이 주어지면 issuer · 인가 URL · 브라우저
 * 로그아웃 URL 만 그것에서 나오고, SDK 가 요청을 보내는 곳은 전부 serverUrl 이다. 없거나 정확히 `""` 이면 오늘과 같다.
 */
final class FrontendUrlTest extends TestCase
{
    private const SERVER = 'http://kc-internal:8080';
    private const FRONTEND = 'HTTPS://Public.Example:443/';
    private const FRONTEND_CANONICAL = 'https://Public.Example';
    private const REALM = 'my realm';
    private const SEGMENT = 'my%20realm';
    private const OIDC = '/protocol/openid-connect';

    /** @var array{priv: string, jwk: array<string, string>}|null */
    private static ?array $key = null;

    private static function serverIssuer(): string
    {
        return self::SERVER . '/realms/' . self::SEGMENT;
    }

    private static function frontendIssuer(): string
    {
        return self::FRONTEND_CANONICAL . '/realms/' . self::SEGMENT;
    }

    private static function config(?string $frontendUrl): KeycloakConfig
    {
        return new KeycloakConfig(
            serverUrl: self::SERVER,
            realm: self::REALM,
            clientId: 'c',
            clientSecret: 's',
            redirectUri: 'https://app.example/cb',
            frontendUrl: $frontendUrl,
        );
    }

    /** @return array<string, string> */
    private static function endpointsOf(OidcEndpoints $e): array
    {
        return [
            'issuer' => $e->issuer(),
            'authorization' => $e->authorization(),
            'token' => $e->token(),
            'introspection' => $e->introspection(),
            'endSession' => $e->endSession(),
            'jwks' => $e->jwks(),
        ];
    }

    /** @return array<string, array{bool, ?string}> 인자를 넘기는가, 그 값 */
    public static function unsetFrontendUrls(): array
    {
        return ['not passed' => [false, null], 'null' => [true, null], 'exactly empty' => [true, '']];
    }

    /** (a) 없음 · null · `""` — 모든 엔드포인트와 브라우저 URL 이 serverUrl 의 것, 오늘과 바이트까지 같다. */
    #[DataProvider('unsetFrontendUrls')]
    public function testFrontendUrlUnsetOrEmptyKeepsEveryEndpoint(bool $pass, ?string $frontendUrl): void
    {
        $cfg = $pass
            ? self::config($frontendUrl)
            : new KeycloakConfig(serverUrl: self::SERVER, realm: self::REALM, clientId: 'c', clientSecret: 's', redirectUri: 'https://app.example/cb');
        $issuer = self::serverIssuer();

        self::assertNull($cfg->frontendUrl());
        self::assertSame(
            [
                'issuer' => $issuer,
                'authorization' => $issuer . self::OIDC . '/auth',
                'token' => $issuer . self::OIDC . '/token',
                'introspection' => $issuer . self::OIDC . '/token/introspect',
                'endSession' => $issuer . self::OIDC . '/logout',
                'jwks' => $issuer . self::OIDC . '/certs',
            ],
            self::endpointsOf(new OidcEndpoints($cfg)),
        );
        $auth = KeycloakClient::create($cfg)->auth();
        self::assertStringStartsWith($issuer . self::OIDC . '/auth?', $auth->createAuthorizationRequest()->url);
        self::assertStringStartsWith($issuer . self::OIDC . '/logout?', $auth->logoutUrl(new TokenSet(accessToken: 'a', idToken: 'i')));
    }

    /** (b) 설정됨 — issuer · authorization 은 frontendUrl(정규형)에서, token · introspection · endSession · jwks 는 serverUrl 에서. */
    public function testFrontendUrlSplitsIssuerAndAuthorizationFromBackChannelEndpoints(): void
    {
        $cfg = self::config(self::FRONTEND);
        $front = self::frontendIssuer();
        $back = self::serverIssuer();

        self::assertSame(self::FRONTEND_CANONICAL, $cfg->frontendUrl());
        self::assertSame(self::SERVER, $cfg->serverUrl);
        self::assertSame(
            [
                'issuer' => $front,
                'authorization' => $front . self::OIDC . '/auth',
                'token' => $back . self::OIDC . '/token',
                'introspection' => $back . self::OIDC . '/token/introspect',
                'endSession' => $back . self::OIDC . '/logout',
                'jwks' => $back . self::OIDC . '/certs',
            ],
            self::endpointsOf(new OidcEndpoints($cfg)),
        );
    }

    /** (c) 브라우저에 주는 인가 요청 URL 과 로그아웃 URL 은 공개 URL 아래다. */
    public function testFrontendUrlAuthorizationRequestAndLogoutUrlAreBrowserFacing(): void
    {
        $auth = KeycloakClient::create(self::config(self::FRONTEND))->auth();
        $front = self::frontendIssuer();

        $authorization = $auth->createAuthorizationRequest()->url;
        $logout = $auth->logoutUrl(new TokenSet(accessToken: 'a', idToken: 'i'));

        self::assertStringStartsWith($front . self::OIDC . '/auth?', $authorization);
        self::assertStringStartsWith($front . self::OIDC . '/logout?', $logout);
        // 쿼리는 오늘과 같다 — 바뀐 것은 앞부분뿐이다.
        self::assertStringContainsString('redirect_uri=' . rawurlencode('https://app.example/cb'), $authorization);
        self::assertSame('client_id=c&id_token_hint=i&post_logout_redirect_uri=' . rawurlencode('https://app.example/cb'), substr($logout, (int) strpos($logout, '?') + 1));
    }

    /** (d) 검증기는 공개 issuer 하나만 받는다 — serverUrl 의 issuer 를 실은 토큰은 거부한다(대체 목록 없음). 액세스 · id_token 둘 다. */
    public function testFrontendUrlValidatorAcceptsOnlyTheFrontendIssuer(): void
    {
        [$auth] = self::recordingAuth(self::config(self::FRONTEND));

        $vt = $auth->validate(self::sign(self::accessClaims(self::frontendIssuer())));
        self::assertSame(self::frontendIssuer(), $vt->issuer);
        $id = $auth->validateIdToken(self::sign(self::idClaims(self::frontendIssuer())));
        self::assertSame(self::frontendIssuer(), $id->issuer);

        foreach (['access' => self::accessClaims(self::serverIssuer()), 'id' => self::idClaims(self::serverIssuer())] as $kind => $claims) {
            try {
                $kind === 'access' ? $auth->validate(self::sign($claims)) : $auth->validateIdToken(self::sign($claims));
                self::fail("$kind: a token whose iss is the serverUrl issuer must be refused when frontendUrl is set");
            } catch (TokenValidationError $e) {
                self::assertSame('issuer mismatch', $e->getMessage(), $kind);
            }
        }
    }

    /** 대조군 — frontendUrl 이 없으면 serverUrl 의 issuer 가 받히고 공개 issuer 는 거부된다(위 시험이 공허하지 않다). */
    public function testFrontendUrlUnsetValidatorKeepsTheServerUrlIssuer(): void
    {
        [$auth] = self::recordingAuth(self::config(null));

        self::assertSame(self::serverIssuer(), $auth->validate(self::sign(self::accessClaims(self::serverIssuer())))->issuer);
        $this->expectException(TokenValidationError::class);
        $this->expectExceptionMessage('issuer mismatch');
        $auth->validate(self::sign(self::accessClaims(self::frontendIssuer())));
    }

    /** (e) JWKS 가져오기 · 토큰 그랜트 · introspection · 백채널 로그아웃 POST 는 serverUrl 의 호스트로 간다 — 공개 호스트로는 하나도 없다. */
    public function testFrontendUrlBackChannelRequestsGoToServerUrl(): void
    {
        [$auth, $log] = self::recordingAuth(self::config(self::FRONTEND));

        $auth->validate(self::sign(self::accessClaims(self::frontendIssuer())));
        $auth->clientCredentialsToken();
        $auth->refresh('rt');
        $auth->introspect('tok');
        $auth->logout('rt');

        $path = '/realms/' . self::SEGMENT . self::OIDC;
        self::assertSame(
            [
                'GET http://kc-internal:8080' . $path . '/certs',
                'POST http://kc-internal:8080' . $path . '/token',
                'POST http://kc-internal:8080' . $path . '/token',
                'POST http://kc-internal:8080' . $path . '/token/introspect',
                'POST http://kc-internal:8080' . $path . '/logout',
            ],
            $log->lines,
        );
    }

    /**
     * (f) serverUrl 과 같은 규칙 · 같은 사유로 거부하고, 이름만 frontendUrl 이다 — 입력을 되울리지 않는다.
     *
     * @return array<string, array{string}>
     */
    public static function refusedFrontendUrls(): array
    {
        $rows = [];
        foreach (['ftp://x', 'https://user@x', 'https://x?q', 'https://x#f', 'https://x:0', 'https://x:', 'https://x y', 'public.example', 'http://', ' https://x'] as $url) {
            $rows[$url] = [$url];
        }

        return $rows;
    }

    #[DataProvider('refusedFrontendUrls')]
    public function testFrontendUrlInvalidRefusedLikeServerUrlWithoutEcho(string $url): void
    {
        $serverReason = self::refusal(static fn () => new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c'));
        self::assertStringStartsWith('serverUrl must be an absolute http(s) URL: ', $serverReason);

        try {
            new KeycloakConfig(serverUrl: self::SERVER, realm: 'r', clientId: 'c', frontendUrl: $url);
            self::fail('frontendUrl must be refused: ' . json_encode($url, JSON_THROW_ON_ERROR));
        } catch (KeycloakConfigError $e) {
            self::assertSame('frontendUrl' . substr($serverReason, \strlen('serverUrl')), $e->getMessage());
            self::assertStringNotContainsString(trim($url), $e->getMessage());
            self::assertNull($e->getPrevious());
        }
    }

    /** 세 대표 사유 — 문구를 고정한다. */
    public function testFrontendUrlRefusalMessages(): void
    {
        $prefix = 'frontendUrl must be an absolute http(s) URL: ';
        self::assertSame($prefix . 'scheme must be http or https', self::refusal(static fn () => self::config('ftp://x')));
        self::assertSame($prefix . 'userinfo not allowed', self::refusal(static fn () => self::config('https://user@x')));
        self::assertSame($prefix . 'query or fragment not allowed', self::refusal(static fn () => self::config('https://x?q')));
        // 정확히 `""` 만 「없음」이다 — 공백뿐인 값은 serverUrl 규칙의 공백 거부다(serverUrl 은 그것을 `required` 로 먼저 막는다).
        self::assertSame($prefix . 'contains whitespace or control characters', self::refusal(static fn () => self::config('   ')));
    }

    /**
     * 정규형 — serverUrl 과 같다: 스킴 소문자 · host 그대로 · 앞 0 · 기본 포트 제거 · 후행 슬래시 제거.
     *
     * @return array<string, array{string, string}>
     */
    public static function canonicalFrontendUrls(): array
    {
        return [
            'HTTPS://Public.Example:443/' => ['HTTPS://Public.Example:443/', 'https://Public.Example'],
            'http://Pub.Example:080//' => ['http://Pub.Example:080//', 'http://Pub.Example'],
            'https://pub.example:08443/auth/' => ['https://pub.example:08443/auth/', 'https://pub.example:8443/auth'],
            'http://[::1]:18481' => ['http://[::1]:18481', 'http://[::1]:18481'],
        ];
    }

    #[DataProvider('canonicalFrontendUrls')]
    public function testFrontendUrlCanonicalisedLikeServerUrl(string $url, string $canonical): void
    {
        $cfg = new KeycloakConfig(serverUrl: self::SERVER, realm: 'r', clientId: 'c', frontendUrl: $url);
        self::assertSame($canonical, $cfg->frontendUrl());
        self::assertSame((new KeycloakConfig(serverUrl: $url, realm: 'r', clientId: 'c'))->serverUrl, $cfg->frontendUrl());
        self::assertSame($canonical . '/realms/r', (new OidcEndpoints($cfg))->issuer());
    }

    /** jsonSerialize · dump 는 redirectUri · expectedAudience 처럼 frontendUrl 을 싣는다. */
    public function testFrontendUrlInTheSerializedConfig(): void
    {
        self::assertSame(self::FRONTEND_CANONICAL, self::config(self::FRONTEND)->jsonSerialize()['frontendUrl'] ?? 'missing');
        self::assertArrayHasKey('frontendUrl', self::config(null)->jsonSerialize());
        self::assertNull(self::config('')->jsonSerialize()['frontendUrl']);
    }

    private static function refusal(\Closure $build): string
    {
        try {
            $build();
        } catch (KeycloakConfigError $e) {
            return $e->getMessage();
        }
        self::fail('expected a KeycloakConfigError');
    }

    /**
     * `KeycloakClient::create` 와 같은 배선(그랜트 · JWKS 가 한 클라이언트)에 요청 기록을 단다 — `METHOD scheme://host:port/path`.
     *
     * @return array{AuthClient, RequestLog}
     */
    private static function recordingAuth(KeycloakConfig $cfg): array
    {
        $log = new RequestLog();
        $jwks = json_encode(['keys' => [self::key()['jwk']]], JSON_THROW_ON_ERROR);
        $json = ['Content-Type' => 'application/json'];
        $route = static function (RequestInterface $r) use ($log, $jwks, $json): PromiseInterface {
            $u = $r->getUri();
            $log->lines[] = $r->getMethod() . ' ' . $u->getScheme() . '://' . $u->getHost() . ($u->getPort() === null ? '' : ':' . $u->getPort()) . $u->getPath();
            $path = $u->getPath();

            return Create::promiseFor(match (true) {
                str_ends_with($path, '/certs') => new Response(200, $json, $jwks),
                str_ends_with($path, '/token') => new Response(200, $json, '{"access_token":"AT","token_type":"Bearer","expires_in":300,"refresh_token":"RT"}'),
                str_ends_with($path, '/token/introspect') => new Response(200, $json, '{"active":true}'),
                str_ends_with($path, '/logout') => new Response(204),
                default => new Response(404),
            });
        };
        $http = new Client(['handler' => HandlerStack::create($route), 'allow_redirects' => false]);
        $endpoints = new OidcEndpoints($cfg);
        $validator = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $http, new HttpFactory()));

        return [new AuthClient($cfg, $endpoints, $validator, $http), $log];
    }

    /** @return array<string, mixed> */
    private static function accessClaims(string $iss): array
    {
        return ['sub' => 'u', 'iss' => $iss, 'aud' => 'c', 'azp' => 'c', 'typ' => 'Bearer', 'exp' => time() + 300, 'iat' => time()];
    }

    /** @return array<string, mixed> */
    private static function idClaims(string $iss): array
    {
        return ['sub' => 'u', 'iss' => $iss, 'aud' => 'c', 'azp' => 'c', 'typ' => 'ID', 'exp' => time() + 300, 'iat' => time()];
    }

    /** @param array<string, mixed> $claims */
    private static function sign(array $claims): string
    {
        return FbJwt::encode($claims, self::key()['priv'], 'RS256', 'fe-kid');
    }

    /** @return array{priv: string, jwk: array<string, string>} */
    private static function key(): array
    {
        if (self::$key === null) {
            $res = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            self::assertNotFalse($res);
            self::assertTrue(openssl_pkey_export($res, $priv));
            self::assertIsString($priv);
            $details = openssl_pkey_get_details($res);
            self::assertIsArray($details);
            $rsa = $details['rsa'];
            self::assertIsArray($rsa);
            self::assertIsString($rsa['n']);
            self::assertIsString($rsa['e']);
            $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
            self::$key = [
                'priv' => $priv,
                'jwk' => ['kty' => 'RSA', 'kid' => 'fe-kid', 'use' => 'sig', 'alg' => 'RS256', 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])],
            ];
        }

        return self::$key;
    }
}

final class RequestLog
{
    /** @var list<string> */
    public array $lines = [];
}
