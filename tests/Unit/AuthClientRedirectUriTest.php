<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Xzawed\Keycloak\AuthClient;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;
use Xzawed\Keycloak\Token\TokenSet;

/**
 * 인가요청·토큰교환의 `redirect_uri`를 **호출당** 받는가 — 나머지 여덟 SDK와 동형.
 *
 * 왜 필요한가: 콜백 URL이 여럿인 앱(멀티테넌트·환경별 콜백)은 클라이언트 하나로 그것을
 * 섬길 수 있어야 한다. php와 rust만 생성 시 config 값에 묶여 있어 **클라이언트를 다시
 * 만들어야** 했고, 하네스 conformance가 그 비대칭을 php 25/26으로 내고 있었다.
 *
 * ⚠️ **둘을 함께 봐야 한다.** OAuth는 토큰 교환의 `redirect_uri`가 인가 때 쓴 값과 **같기를**
 * 요구한다(RFC 6749 §4.1.3). 인가 URL만 고치면 교환이 config 값을 보내 Keycloak이 거부한다.
 */
final class AuthClientRedirectUriTest extends TestCase
{
    private const CONFIG_URI = 'https://app/cb';
    private const PER_CALL_URI = 'https://tenant-b.app/callback';

    /** 토큰 엔드포인트로 실제로 나간 요청 — 아래 핸들러가 채운다. */
    private ?RequestInterface $sent = null;

    public function testAuthorizationUrlUsesPerCallRedirectUri(): void
    {
        $req = $this->auth()->createAuthorizationRequest(self::PER_CALL_URI);
        self::assertSame(self::PER_CALL_URI, $this->queryParam($req->url, 'redirect_uri'));
    }

    /** 인자를 안 주면 config 값 — 기존 소비자가 그대로 돈다(가산적 변경). */
    public function testAuthorizationUrlFallsBackToConfigRedirectUri(): void
    {
        $req = $this->auth()->createAuthorizationRequest();
        self::assertSame(self::CONFIG_URI, $this->queryParam($req->url, 'redirect_uri'));
    }

    public function testExchangeCodeSendsPerCallRedirectUri(): void
    {
        $this->auth()->exchangeCode('the-code', 'the-verifier', null, self::PER_CALL_URI);
        self::assertSame(self::PER_CALL_URI, $this->bodyParam('redirect_uri'));
    }

    public function testExchangeCodeFallsBackToConfigRedirectUri(): void
    {
        $this->auth()->exchangeCode('the-code', 'the-verifier');
        self::assertSame(self::CONFIG_URI, $this->bodyParam('redirect_uri'));
    }

    // ── logoutUrl() 는 end-session 엔드포인트에 세 매개변수만 붙인다 — 예전에는 upstream `getLogoutUrl` 이 인가 요청의 매개변수
    // (아무도 갖지 않는 state · scope · response_type · approval_prompt · PKCE challenge)를 실었고, Keycloak 26.6 은 그 state 를
    // 로그아웃 뒤 리다이렉트에 되울렸다(`302 Location: …?state=…`). 순서와 RFC 3986 인코딩까지 고정한다. ──

    private const END_SESSION = 'https://kc:8080/realms/it-realm/protocol/openid-connect/logout';

    /** @return iterable<string, array{?string, ?string, string}> */
    public static function logoutUrlAssembledRows(): iterable
    {
        // [config redirectUri, TokenSet idToken, 기대 쿼리]
        yield 'id_token and redirect URI' => [self::CONFIG_URI, 'the-id-token', 'client_id=it-client&id_token_hint=the-id-token&post_logout_redirect_uri=https%3A%2F%2Fapp%2Fcb'];
        yield 'neither — client_id alone' => [null, null, 'client_id=it-client'];
        yield 'redirect URI, no id_token' => [self::CONFIG_URI, null, 'client_id=it-client&post_logout_redirect_uri=https%3A%2F%2Fapp%2Fcb'];
        yield 'an empty id_token is unset' => [self::CONFIG_URI, '', 'client_id=it-client&post_logout_redirect_uri=https%3A%2F%2Fapp%2Fcb'];
        yield 'id_token, no redirect URI' => [null, 'the-id-token', 'client_id=it-client&id_token_hint=the-id-token'];
        // RFC 1738 꼴(PHP 기본)과 갈리는 둘 — 공백은 + 가 아니라 %20, `~` 는 %7E 가 아니라 그대로. 공백은 redirectUri 가 받지 않아 id_token 에 싣는다.
        yield 'RFC 3986 encoding — %20 and a bare ~' => ['https://app/~cb', 'id tok~', 'client_id=it-client&id_token_hint=id%20tok~&post_logout_redirect_uri=https%3A%2F%2Fapp%2F~cb'];
    }

    /**
     * ⚠️ 「redirectUri `''` 는 미설정」 칸은 여기서 만들 수 없다 — `KeycloakConfig` 가 `redirectUri: ''` 를 생성 때
     * `RedirectUri::NOT_ABSOLUTE` 로 거부한다(그 클래스는 final readonly 다). `AuthClient` 의 `''` 가드는 방어선이다.
     */
    #[DataProvider('logoutUrlAssembledRows')]
    public function testLogoutUrlAssembledFromTheEndSessionEndpointAlone(?string $redirectUri, ?string $idToken, string $query): void
    {
        $url = $this->auth($redirectUri)->logoutUrl(new TokenSet(accessToken: 'at', idToken: $idToken));

        self::assertSame(self::END_SESSION . '?' . $query, $url);
        $keys = array_map(static fn (string $pair): string => explode('=', $pair, 2)[0], explode('&', (string) parse_url($url, PHP_URL_QUERY)));
        foreach (['state', 'scope', 'response_type', 'approval_prompt', 'code_challenge', 'code_challenge_method', 'redirect_uri'] as $authorizationParameter) {
            self::assertNotContains($authorizationParameter, $keys, 'an authorization-request parameter on the logout URL');
        }
    }

    /** 무작위가 없다 — 같은 토큰이면 같은 URL 이다(예전에는 부를 때마다 새 state · PKCE challenge 가 실렸다). */
    public function testLogoutUrlAssembledIsDeterministic(): void
    {
        $auth = $this->auth();
        $tokens = new TokenSet(accessToken: 'at', idToken: 'the-id-token');

        self::assertSame($auth->logoutUrl($tokens), $auth->logoutUrl($tokens));
    }

    /**
     * logoutUrl() 은 provider 를 건드리지 않는다 — 예전에는 upstream 이 PKCE verifier 를 새로 만들어 provider 에 남겼고,
     * league 는 그것이 있으면 **모든** 그랜트에 `code_verifier` 를 싣는다(`AbstractProvider::getAccessToken`). 그래서 새 클라이언트의
     * logoutUrl() 뒤 client_credentials 요청 본문에 아무도 만든 적 없는 verifier 가 실렸다 — SDK 밖에서 볼 수 있는 부작용이다.
     */
    public function testLogoutUrlAssembledLeavesNoPkceVerifierForTheNextGrant(): void
    {
        $auth = $this->auth();
        self::assertStringStartsWith(self::END_SESSION . '?', $auth->logoutUrl(new TokenSet(accessToken: 'at', idToken: 'the-id-token')));
        $auth->clientCredentialsToken();

        self::assertInstanceOf(RequestInterface::class, $this->sent, '토큰 요청이 나가지 않았다');
        parse_str((string) $this->sent->getBody(), $params);
        self::assertSame('client_credentials', $params['grant_type'] ?? null);
        self::assertArrayNotHasKey('code_verifier', $params, 'logoutUrl() left a PKCE verifier in the provider');
    }

    // ── 묵은 PKCE verifier(등록부 audit-1218-hidden-behaviour) — league 는 provider 에 verifier 가 남아 있으면 **모든** 그랜트에
    // `code_verifier` 로 싣는다(`AbstractProvider::getAccessToken`). createAuthorizationRequest() 가 만든 verifier(아직 교환되지 않은
    // 사용자 인가의 비밀)와 exchangeCode() 가 넘겨받은 verifier 가 다음 client_credentials · refresh 본문에 실려 나갔다. ──

    /** @return iterable<string, array{string, string}> */
    public static function stalePkceVerifierRows(): iterable
    {
        // [앞선 호출, 뒤따르는 그랜트]
        yield 'authorization request → client_credentials' => ['authorize', 'client_credentials'];
        yield 'authorization request → refresh' => ['authorize', 'refresh_token'];
        yield 'code exchange → client_credentials' => ['exchange', 'client_credentials'];
        yield 'code exchange → refresh' => ['exchange', 'refresh_token'];
    }

    #[DataProvider('stalePkceVerifierRows')]
    public function testStalePkceVerifierIsNotSentByTheNextGrant(string $before, string $grant): void
    {
        $auth = $this->auth();
        if ($before === 'authorize') {
            $auth->createAuthorizationRequest();
        } else {
            $auth->exchangeCode('the-code', 'the-verifier');
        }
        $grant === 'refresh_token' ? $auth->refresh('the-refresh-token') : $auth->clientCredentialsToken();

        self::assertInstanceOf(RequestInterface::class, $this->sent, '토큰 요청이 나가지 않았다');
        parse_str((string) $this->sent->getBody(), $params);
        self::assertSame($grant, $params['grant_type'] ?? null);
        self::assertArrayNotHasKey('code_verifier', $params, 'a PKCE verifier from an earlier call rode on a ' . $grant . ' request');
    }

    /** 교환은 넘겨받은 verifier 를 싣는다 — 그 사이 다른 인가 요청이 만든 verifier 가 아니다. */
    public function testStalePkceVerifierExchangeSendsTheGivenVerifier(): void
    {
        $auth = $this->auth();
        $auth->createAuthorizationRequest();
        $auth->exchangeCode('the-code', 'the-verifier');

        self::assertSame('the-verifier', $this->bodyParam('code_verifier'));
    }

    /** 빈 verifier 는 싣지 않는다 — provider 에 둘 때의 league 규칙(`!empty`) 그대로다(Grok 레그 지목 · 옵션으로 옮기며 바뀌지 않게). */
    public function testStalePkceVerifierEmptyIsNotSent(): void
    {
        $this->auth()->exchangeCode('the-code', '');

        self::assertInstanceOf(RequestInterface::class, $this->sent, '토큰 요청이 나가지 않았다');
        parse_str((string) $this->sent->getBody(), $params);
        self::assertSame('authorization_code', $params['grant_type'] ?? null);
        self::assertArrayNotHasKey('code_verifier', $params);
    }

    private function queryParam(string $url, string $name): string
    {
        $qs = parse_url($url, PHP_URL_QUERY);
        self::assertIsString($qs);
        parse_str($qs, $params);
        self::assertArrayHasKey($name, $params);
        self::assertIsString($params[$name]);

        return $params[$name];
    }

    private function bodyParam(string $name): string
    {
        self::assertInstanceOf(RequestInterface::class, $this->sent, '토큰 요청이 나가지 않았다');
        parse_str((string) $this->sent->getBody(), $params);
        self::assertArrayHasKey($name, $params, '토큰 요청 본문에 ' . $name . ' 이 없다');
        self::assertIsString($params[$name]);

        return $params[$name];
    }

    /**
     * ⚠️ Guzzle의 history 미들웨어를 쓰지 않는다 — 그 컨테이너 타입이 `array|ArrayAccess<int, array>`
     * 라 by-ref로도 `ArrayObject`로도 phpstan(level max + strict)을 통과시키기 어렵다.
     * 요청을 그대로 잡는 핸들러가 타입이 정확하고 읽기도 쉽다.
     */
    private function auth(?string $redirectUri = self::CONFIG_URI): AuthClient
    {
        $cfg = new KeycloakConfig(
            serverUrl: 'https://kc:8080',
            realm: 'it-realm',
            clientId: 'it-client',
            clientSecret: 's',
            redirectUri: $redirectUri,
        );
        $endpoints = new OidcEndpoints($cfg);
        $capture = function (RequestInterface $request): object {
            $this->sent = $request;

            return Create::promiseFor(new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 60,
            ], JSON_THROW_ON_ERROR)));
        };
        $tokenHttp = new Client(['handler' => HandlerStack::create($capture)]);

        $jwksHttp = new class () implements ClientInterface {
            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                throw new \RuntimeException('JWKS must not be fetched here');
            }
        };
        $validator = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $jwksHttp, new HttpFactory()));

        return new AuthClient($cfg, $endpoints, $validator, $tokenHttp);
    }
}
