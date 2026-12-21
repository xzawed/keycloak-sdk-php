<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Admin;

use Fschmtt\Keycloak\Builder;
use Fschmtt\Keycloak\Keycloak;
use Fschmtt\Keycloak\OAuth\GrantType;
use GuzzleHttp\Client as GuzzleClient;
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\Http\HttpOptions;
use Xzawed\Keycloak\Internal\AdminResponseBody;
use Xzawed\Keycloak\Internal\AdminTokenStorage;
use Xzawed\Keycloak\Internal\BearerToken;
use Xzawed\Keycloak\Internal\ClientAssertion;
use Xzawed\Keycloak\Internal\ClientSecret;
use Xzawed\Keycloak\Internal\RealmSegment;
use Xzawed\Keycloak\Internal\TokenResponseCap;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\Exception\KeycloakConfigError;

/**
 * Admin facade wrapping fschmtt (the admin REST client). Network-boundary module — omitted from the coverage gate
 * (phpunit.xml). The actual CRUD is verified by the Task 11 integration tests.
 */
final class AdminClient
{
    private readonly Keycloak $kc;
    private readonly string $realm;
    /** The admin token cache fschmtt uses — held here too so the dump guards (`FacadeDumpTest`) walk it. */
    private readonly AdminTokenStorage $tokens;

    public function __construct(KeycloakConfig $config)
    {
        // tls_client_auth 는 인증서로 인증한다 — 시크릿 없이 부여한다. 그 밖에 시크릿이 없으면(null · "") 부여할 수 없다.
        $secret = ClientSecret::of($config);
        if ($secret === null && $config->clientAuthentication() === null) {
            throw new KeycloakConfigError('admin requires clientSecret (client-credentials)');
        }
        $this->realm = $config->realm;
        // 토큰 응답 상한(`TokenResponseCap`) — fschmtt 가 토큰을 받는 요청에만 걸고 admin REST 응답(사용자 목록 등)은 건드리지 않는다.
        // admin REST 응답 본문(`AdminResponseBody`)은 그 나머지 요청에 — 읽지 않는 2xx 본문은 받지 않고 오류 본문은 상한에서 자른다.
        // 둘 다 맨 안쪽(`push`)이라 http_errors 보다 먼저 본문을 받는다 — 오류 상태의 본문도 상한을 지난다.
        // Bearer 문법(`BearerToken`)은 그 바깥 — 상한이 판정한 토큰 응답에서 fschmtt 가 받아 두기 전에 access token 을 거부한다.
        $stack = HttpOptions::stack($config); // POST 마다 새 연결 — 다시 쓴 연결이 끊기면 curl 이 생성 POST 를 다시 보낸다(그 docblock)
        $stack->push(BearerToken::grantMiddleware(self::isTokenGrant(...)), 'bearer_grammar');
        $stack->push(TokenResponseCap::middleware(self::isTokenGrant(...), 'admin token response'), 'token_response_cap');
        $stack->push(AdminResponseBody::middleware(self::isTokenGrant(...)), 'admin_response_body');
        // 파사드 요청이 401 을 받으면 그것이 보낸 토큰을 캐시에서 버린다(`AdminTokenStorage`) — 다음 파사드 호출이 새로 부여받는다.
        $this->tokens = new AdminTokenStorage();
        $stack->push($this->tokens->middleware(self::isTokenGrant(...)), 'admin_token_invalidation');
        // private_key_jwt — fschmtt has no client-assertion option, so each of its grants gets the two form fields set here,
        // with a new assertion per grant (`ClientAssertion::grantMiddleware`, `AdminPrivateKeyJwtTest`). A no-op in other modes.
        $stack->push(ClientAssertion::grantMiddleware($config, self::isTokenGrant(...)), 'private_key_jwt');
        $guzzle = new GuzzleClient(['handler' => $stack] + HttpOptions::guzzle($config));
        // fschmtt 은 부여 URL 을 `{base}/realms/{realm}/protocol/openid-connect/token` 으로 날것 그대로 잇는다 — 그래서 auth 레인의
        // issuer 조각을 넘긴다(그 토큰 URL 과 같다). 전에는 realm `%2e%2e` 를 Guzzle 이 점 조각으로 풀어 `/protocol/...` 로 접었다(404).
        $this->kc = ErrorTranslation::call(fn (): Keycloak => (new Builder())
            ->withBaseUrl($config->serverUrl)
            ->withTokenStorage($this->tokens)
            // ⚠️ 시크릿 없음(tls_client_auth)은 `""` 로 넘긴다 — fschmtt 의 `ClientCredentials::toRequestParams()` (와 그 refresh 부여)가
            // `array_filter` 로 빈 값을 키째 빼, 폼은 grant_type · client_id 뿐이다. 그 모양은 `composer.json` 의 정확한 핀이 지키고
            // `AdminTlsClientAuthTest` 가 실제 스택으로 잰다(핀이 움직이면 그 시험이 드리프트 가드다).
            ->withGrantType(GrantType::clientCredentials(
                clientId: $config->clientId,
                clientSecret: $secret ?? '',
                realm: RealmSegment::of($config->realm),
            ))
            ->withHttpClient($guzzle)
            // 버전을 정해 주면 fschmtt 는 `GET /admin/serverinfo` 로 감지하지 않는다 — Keycloak 26.4+ 는 manage-realm 이 없는 계정에
            // 그 응답의 `systemInfo` 를 숨겨, 감지가 실패하면 최소 권한 계정의 admin 호출이 전부 실패했다(`AdminServerVersionTest`).
            ->withVersion($config->adminServerVersion)
            ->build());
    }

    /**
     * ⚠️ The fschmtt client holds the credentials, so a dump printed the client secret verbatim (measured 2026-09-26).
     * That object is not shown — take it out with `raw()` if you need it.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['realm' => $this->realm];
    }

    public function users(): UsersResource
    {
        return new UsersResource($this->kc, $this->realm);
    }

    public function clients(): ClientsResource
    {
        return new ClientsResource($this->kc, $this->realm);
    }

    public function realms(): RealmsResource
    {
        return new RealmsResource($this->kc);
    }

    public function roles(): RolesResource
    {
        return new RolesResource($this->kc, $this->realm);
    }

    public function groups(): GroupsResource
    {
        return new GroupsResource($this->kc, $this->realm);
    }

    /** Escape hatch — the underlying fschmtt client (a documented hiding exception). */
    public function raw(): Keycloak
    {
        return $this->kc;
    }

    /**
     * fschmtt 의 토큰 부여(client_credentials 와 그 refresh_token) — Bearer 없이 토큰 경로로 가는 요청. admin REST 요청은 전부 Bearer 를
     * 싣는다. `ErrorTranslation::failed()` 와 같은 규칙이다(꼬리만으로는 못 가른다 — 그 상수의 docblock).
     */
    private static function isTokenGrant(RequestInterface $request): bool
    {
        // `ErrorTranslation::isTokenGrant` 와 같은 규칙이다 — 오류 번역이 그것으로 부여의 실패를 auth 계급으로 낸다.
        return !$request->hasHeader('Authorization') && str_ends_with($request->getUri()->getPath(), ErrorTranslation::TOKEN_PATH);
    }
}
