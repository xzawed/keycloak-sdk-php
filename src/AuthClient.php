<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

use GuzzleHttp\ClientInterface as GuzzleClientInterface;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\GuzzleException;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use League\OAuth2\Client\Token\AccessToken;
use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\Exception\KeycloakException;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\Exception\SanitizedCause;
use Xzawed\Keycloak\Exception\TokenValidationError;
use Xzawed\Keycloak\Internal\ClientAssertion;
use Xzawed\Keycloak\Internal\ClientSecret;
use Xzawed\Keycloak\Internal\JsonMembers;
use Xzawed\Keycloak\Internal\LogoutAnswer;
use Xzawed\Keycloak\Internal\OAuthErrorCode;
use Xzawed\Keycloak\Internal\PkceKeycloakProvider;
use Xzawed\Keycloak\Internal\RedirectUri;
use Xzawed\Keycloak\Internal\ResponseFailure;
use Xzawed\Keycloak\Internal\ResponseStalled;
use Xzawed\Keycloak\Internal\ResponseTooLarge;
use Xzawed\Keycloak\Internal\TokenContentType;
use Xzawed\Keycloak\Internal\TokenResponseCap;
use Xzawed\Keycloak\Internal\TokenResponseRefused;
use Xzawed\Keycloak\Internal\TokenResponseUnusable;
use Xzawed\Keycloak\Token\AuthorizationRequest;
use Xzawed\Keycloak\Token\IntrospectionResult;
use Xzawed\Keycloak\Token\TokenSet;
use Xzawed\Keycloak\Token\ValidatedToken;

/**
 * Authentication facade — wraps league/oauth2-client + stevenmaguire/oauth2-keycloak and implements
 * introspect/logout (RFC 7662 + back-channel) by hand. validate() is delegated to the T7 JwtValidator.
 *
 * Network-boundary module — omitted from the coverage gate (phpunit.xml). The full flow is verified by the Task 11
 * integration tests.
 */
final class AuthClient
{
    /** Only selects the provider's >=20 behaviour (its scope/logout branches, both bypassed here) — unrelated to `adminServerVersion`. */
    private const PROVIDER_VERSION = '26.0.0';

    private PkceKeycloakProvider $provider;

    /**
     * @param GuzzleClientInterface $http The client the token grants, introspection and logout go through — validate()
     *   and validateIdToken() fetch the JWKS through the client of the JwksStore behind `$validator`. ⚠️ It is used as-is,
     *   redirect setting included, and Guzzle's default follows redirects (`allow_redirects`: up to 5), to another origin
     *   as well — the SDK then uses the answer it gets there. On a 307 or 308 the form body is sent again: the token grants
     *   (league/oauth2-client authenticates the client in the body) and logout carry the `client_secret` in it, next to
     *   the authorization code and PKCE `code_verifier` or the `refresh_token`; introspection carries the token being
     *   introspected. Guzzle drops `Authorization` on a cross-origin redirect, not the body. Pass a client built with
     *   `['allow_redirects' => false]`, as `KeycloakClient::create()` does. ⚠️ With the curl handler, a POST that meets a
     *   reused connection broken before any response byte is sent again — a processed code exchange, refresh or logout
     *   reaches the server twice. `KeycloakClient::create()` sends every POST on a fresh connection
     *   (`CURLOPT_FRESH_CONNECT`); a client you build yourself needs the same.
     */
    public function __construct(
        private readonly KeycloakConfig $config,
        private readonly OidcEndpoints $endpoints,
        private readonly JwtValidator $validator,
        private readonly GuzzleClientInterface $http,
    ) {
        $this->provider = new PkceKeycloakProvider([
            'authServerUrl' => $config->serverUrl,
            'realm' => $config->realm,
            'clientId' => $config->clientId,
            // 시크릿이 없으면(null · "") null — 그 프로바이더가 부여에서 `client_secret` 키째 뺀다(`PkceKeycloakProvider::getAccessTokenRequest`).
            'clientSecret' => ClientSecret::of($config),
            'redirectUri' => $config->redirectUri ?? '',
            'version' => self::PROVIDER_VERSION,
        ], ['httpClient' => $http]);
        // 토큰 그랜트의 기반은 serverUrl(`authServerUrl`), 브라우저 인가 URL 은 `OidcEndpoints` 의 것(frontendUrl 이 있으면 그 아래)이다.
        $this->provider->useAuthorizationEndpoint($endpoints->authorization());
    }

    /**
     * The `scope` parameter is always `openid` once, first, then the configured scopes in order.
     *
     * @param string|null $redirectUri The callback URL to use for this request only. null means the config value.
     *   ⚠️ This is where an app with several callbacks (multi-tenant, per environment) serves them with one client —
     *   isomorphic with the other eight SDKs. **Pass the same value to `exchangeCode()`** (RFC 6749 §4.1.3).
     *   It must be an absolute URI without a fragment that Keycloak can parse (RFC 6749 §3.1.2 · RFC 3986 §2) — anything
     *   else throws KeycloakConfigError before state, PKCE or nonce exist, and so does null when the config has no
     *   `redirectUri` either (there would be none to send). It is sent exactly as given.
     */
    public function createAuthorizationRequest(?string $redirectUri = null): AuthorizationRequest
    {
        RedirectUri::check($redirectUri ?? $this->config->redirectUri);   // 실릴 값 — 둘 다 null 이면 빈 redirect_uri= 다(R1)
        // league/oauth2-client getAuthorizationUrl(['nonce' => $n])는 쿼리에 nonce=를 그대로 싣는다
        // (실측 2026-08-15: HAS_NONCE_KEY=yes MATCHES=yes). pkceMethod 생성자 옵션의 no-op과 다른 부류.
        $nonce = self::randomUrlSafe();
        $options = [
            'scope' => self::authorizationScope($this->config->scopes),
            'nonce' => $nonce,
        ];
        // ⚠️ 키가 비어 있으면 상류가 생성자 값으로 채운다(`AbstractProvider::getAuthorizationParameters`).
        // 그래서 null일 때는 **키 자체를 넣지 않는다** — 빈 문자열을 넣으면 config 폴백이 죽는다.
        if ($redirectUri !== null) {
            $options['redirect_uri'] = $redirectUri;
        }
        $url = $this->provider->getAuthorizationUrl($options);

        return new AuthorizationRequest(
            url: $url,
            state: $this->provider->getState(),
            codeVerifier: $this->provider->takePkceCode(),   // provider 에 남기지 않는다 — 그 docblock
            nonce: $nonce,
        );
    }

    /**
     * Authorization-code + PKCE token exchange. Checking the OAuth `state` in the callback against the value issued by
     * createAuthorizationRequest() is the caller's responsibility (the SDK is stateless, so it does not verify state —
     * isomorphic with the Node/Go/C# SDKs).
     *
     * When `$expectedNonce` is given (the nonce createAuthorizationRequest() returned), the response's id_token is
     * checked by validateIdToken() — signature · iss · an aud containing `clientId` · exp · typ "ID" · azp — and then its
     * nonce claim is compared — OIDC nonce replay protection. `expectedAudience` applies only to validate()'s access token.
     * A mismatch, an absence and a validation failure are all rejected (fail-closed); a validation failure is the
     * `invalid id_token` KeycloakAuthError. With null, id_token validation is skipped (a pattern common to eight languages —
     * it is not made mandatory).
     */
    public function exchangeCode(
        #[\SensitiveParameter] string $code,
        #[\SensitiveParameter] string $codeVerifier,
        ?string $expectedNonce = null,
        ?string $redirectUri = null,
    ): TokenSet {
        // verifier 는 이 요청의 옵션이다 — provider 에 두면 league 가 뒤따르는 모든 그랜트에 싣는다(`PkceKeycloakProvider::takePkceCode`).
        // 빈 값은 싣지 않는다 — provider 에 둘 때 league 의 `!empty` 규칙 그대로다.
        $options = $codeVerifier === '' ? ['code' => $code] : ['code' => $code, 'code_verifier' => $codeVerifier];
        // ⚠️ 인가 때 쓴 값과 **같아야** 한다(RFC 6749 §4.1.3) — 다르면 Keycloak이 거부한다.
        // null일 때 키를 넣지 않는 이유는 createAuthorizationRequest()와 같다(상류 폴백 보존).
        if ($redirectUri !== null) {
            $options['redirect_uri'] = $redirectUri;
        }
        $tokens = $this->toTokenSet($this->getAccessToken('authorization_code', $options));
        if ($expectedNonce !== null) {
            $this->requireValidNonce($tokens->idToken, $expectedNonce);
        }

        return $tokens;
    }

    /**
     * id_token의 nonce 클레임을 대조하기 전에 공개 validateIdToken() 으로 검증한다 — id_token 검사는 하나라서 교환과
     * 소비자의 직접 호출이 갈라질 수 없다. 거부는 자매 언어와 같이 Auth 계급(KeycloakAuthError)이다 — TokenValidationError는
     * validator가 던지고 여기서 감싼다(Ruby AuthError 동형).
     */
    private function requireValidNonce(#[\SensitiveParameter] ?string $idToken, string $expectedNonce): void
    {
        if ($idToken === null || $idToken === '') {
            throw new KeycloakAuthError('authorization code exchange failed: missing id_token for nonce validation');
        }
        try {
            $validated = $this->validateIdToken($idToken);
        } catch (TokenValidationError $e) {
            throw new KeycloakAuthError('authorization code exchange failed: invalid id_token: ' . $e->getMessage(), previous: $e);
        }
        $actual = $validated->claims['nonce'] ?? null;
        if (!is_string($actual) || $actual !== $expectedNonce) {
            throw new KeycloakAuthError('authorization code exchange failed: unexpected nonce');
        }
    }

    /** state/PKCE와 같은 강도의 URL-safe 난수(base64url, 패딩 없음). */
    private static function randomUrlSafe(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '=');
    }

    /**
     * 인가 요청의 scope — 정확한 openid 를 맨 앞에 한 번, 이어서 설정값을 공백으로 나눈 토큰을 순서대로(빈 토큰·openid 제외).
     * openid 가 없으면 Keycloak 이 id_token 을 주지 않아 nonce 교환이 늘 실패했다(AuthUrlOpenidScopeTest). 아홉 언어가 같은
     * 문자열을 낸다(Rust 는 openidconnect 가 맨 앞에 붙인다). ⚠️ 빈 문자열을 넘기면 상류가 기본 스코프(`profile email openid`)로
     * 채웠다 — 결과가 늘 openid 를 담으므로 그 길은 닫힌다. client_credentials 는 설정값 그대로다.
     *
     * @param array<int, string> $scopes
     */
    private static function authorizationScope(array $scopes): string
    {
        $rest = [];
        foreach ($scopes as $scope) {
            foreach (explode(' ', $scope) as $token) {
                if ($token !== '' && $token !== 'openid') {
                    $rest[] = $token;
                }
            }
        }

        return implode(' ', ['openid', ...$rest]);
    }

    public function clientCredentialsToken(): TokenSet
    {
        // config.scopes를 client-credentials 요청에 전달한다(authz-url과 동형). 누락 시 커스텀 스코프가
        // 무시돼 언더스코프 토큰이 발급된다(다른 SDK는 모두 threading — Node/Rust token-provider 동형).
        $options = $this->config->scopes === [] ? [] : ['scope' => implode(' ', $this->config->scopes)];

        return $this->toTokenSet($this->getAccessToken('client_credentials', $options));
    }

    public function refresh(#[\SensitiveParameter] string $refreshToken): TokenSet
    {
        return $this->toTokenSet($this->getAccessToken('refresh_token', ['refresh_token' => $refreshToken]));
    }

    /**
     * Validates an access token (JwtValidator::validate()). It is accepted only when its payload `typ` is `Bearer` or
     * `DPoP`, ignoring ASCII case; another Keycloak kind — an id_token included — is refused by name, anything else (a
     * missing `typ` included) without quoting it. An id_token is validateIdToken()'s.
     *
     * @throws TokenValidationError on a validation failure
     */
    public function validate(#[\SensitiveParameter] string $accessToken): ValidatedToken
    {
        return $this->validator->validate($accessToken);
    }

    /**
     * Validates an id_token exactly as exchangeCode() does before it compares the nonce: the signature against the key
     * store validate() uses (one JWKS cache, one set of refetch gates), the algorithm pin, the length cap, an exact iss,
     * an aud that contains this client's `clientId` — whatever `expectedAudience` says, which names the access-token
     * audience — exp with the clock skew, a payload `typ` that is exactly "ID" (what Keycloak puts on every id_token),
     * and `azp` per OIDC Core §3.1.3.7 steps 4–5: required when aud has more than one value, and equal to `clientId`
     * when present. It takes no nonce — comparing one is exchangeCode()'s.
     *
     * @throws TokenValidationError on a validation failure, as validate() does
     */
    public function validateIdToken(#[\SensitiveParameter] string $idToken): ValidatedToken
    {
        return $this->validator->validateIdToken($idToken, $this->config->clientId);
    }

    public function introspect(#[\SensitiveParameter] string $token): IntrospectionResult
    {
        // RFC 7662 — league/stevenmaguire 미제공, 손수 POST. 시크릿이 있으면 client_secret_basic — RFC 6749 §2.3.1: Basic 자격증명은
        // 각 구성요소를 먼저 percent-encode한다(secret에 ':'/예약문자가 있어도 자격증명이 깨지지 않도록). 없으면(공개 · tls_client_auth)
        // 폼 `client_id` 만 — Keycloak 26.6 은 client-x509 클라이언트의 Basic `id:` 를 401 로 거부한다(`ClientSecret`).
        // ⚠️ 갈래를 한 줄 식으로 둔다 — 이 파일은 통합으로만 재는 경계라 실서버가 안 밟는 갈래 줄이 통합 하한을 깎는다.
        $secret = ClientSecret::of($this->config);
        $headers = ['Content-Type' => 'application/x-www-form-urlencoded'] + ($secret === null ? [] : ['Authorization' => 'Basic ' . base64_encode(rawurlencode($this->config->clientId) . ':' . rawurlencode($secret))]);
        $form = ['token' => $token] + ($secret === null ? ['client_id' => $this->config->clientId] : []) + ClientAssertion::fields($this->config, $this->endpoints->issuer());   // 힌트 없음 — 다른 여덟과 같다(RFC 7662 §2.1: 선택). private_key_jwt 면 새 assertion
        // 응답 본문은 상한까지만 받고 한 번만 읽는다 — 싱크가 전송을 끊고 판독기가 판정한다(`TokenResponseCap`).
        $sink = TokenResponseCap::sink();
        try {
            $response = $this->http->request('POST', $this->endpoints->introspection(), [
                'headers' => $headers,
                'form_params' => $form,
                'sink' => $sink,
            ]);
        } catch (ConnectException $e) {
            throw new KeycloakTransportError('introspection unreachable', previous: SanitizedCause::of($e));
        } catch (GuzzleException $e) {
            if (TokenResponseCap::overflowed($sink)) {
                throw self::introspectionTooLarge();   // curl 이 짧은 쓰기에 끊은 전송(CURLE_WRITE_ERROR) — 오류 상태의 본문 포함
            }
            // 서버가 준 답이면 auth(그 본문의 OAuth 코드를 보낸 비밀에 대어 싣는다 — 등록부 oauth-error-code-surface-divergent), 응답이 없으면(TLS · 깨진 머리) transport
            throw ResponseFailure::of($e, 'introspection', sent: [$this->config->clientSecret, $token]);
        } catch (KeycloakException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new KeycloakTransportError('introspection failed unexpectedly', previous: SanitizedCause::of($e));
        }
        try {
            $body = TokenResponseCap::read($response->getBody());
        } catch (ResponseStalled) {
            throw new KeycloakTransportError('introspection response stalled before its end');   // 앞부분으로 판정하지 않는다
        } catch (\Throwable $e) {
            throw new KeycloakTransportError('introspection response could not be read', previous: SanitizedCause::of($e));
        }
        if ($body === null) {
            throw self::introspectionTooLarge();
        }
        $json = JsonMembers::decode($body);   // 같은 이름을 두 번 실은 객체가 있으면 null — 그 본문의 `error` 는 세지 않는다
        // 성공은 200 뿐이다(SDK 의 규칙 — RFC 7662 §2.2 는 상태를 정하지 않고 그 예와 Keycloak 이 200 이다) — 다른 2xx 는 오류 상태처럼
        // 실패한다: 같은 문구 · 본문이 실은 코드, 본문의 나머지는 읽지
        // 않는다(`ResponseFailure::of` — 등록부 token-success-status-range-divergent). 그 판정이 JSON 판독보다 앞이다(400 도 그렇다).
        $status = $response->getStatusCode();
        if ($status > 200 && $status < 300) {
            throw new KeycloakAuthError('introspection failed', oauthError: OAuthErrorCode::carried(is_array($json) ? ($json['error'] ?? null) : null, $this->config->clientSecret, $token));
        }
        if (is_array($json) && OAuthErrorCode::isErrorResponse($json)) {
            // 성공 상태여도 OAuth 오류 응답이다 — 오류 상태의 답과 같은 문구(`ResponseFailure::of`)로 실패하고 옆의 `active` 는 읽지
            // 않는다. 코드는 이 요청이 보낸 비밀(client secret · 물은 토큰)과 겹치지 않을 때만 싣는다(`OAuthErrorCode`).
            throw new KeycloakAuthError('introspection failed', oauthError: OAuthErrorCode::carried($json['error'] ?? null, $this->config->clientSecret, $token));
        }
        // 그 밖의 200 은 `application/json` 일 때만 결과다 — 본문을 읽기 전이라 JSON 이 아닌 본문도 그 거부다(판정 · 문구는
        // `TokenContentType::requireIntrospectionJson` 이 갖는다 — 이 파일은 통합으로만 재는 경계라 실서버가 안 밟는 거부 줄을 두지 않는다).
        TokenContentType::requireIntrospectionJson($response->getHeaderLine('Content-Type'));
        JsonMembers::requireUniqueIntrospection($body);   // 그다음 같은 이름 둘 — 판정 · 문구는 거기 있다(같은 까닭)
        if (!is_array($json)) {
            throw new KeycloakAuthError('introspection returned non-JSON');
        }

        return IntrospectionResult::fromArray(self::stringKeyed($json));
    }

    private static function introspectionTooLarge(): KeycloakTransportError
    {
        return new KeycloakTransportError(sprintf('introspection response exceeds %d bytes', TokenResponseCap::TOKEN_RESPONSE_MAX_BYTES));
    }

    /**
     * The browser end-session URL: `client_id`, then `id_token_hint` when the tokens hold a non-empty id_token, then
     * `post_logout_redirect_uri` when the config has a non-empty `redirectUri` — nothing else, encoded per RFC 3986.
     * It hangs off the issuer, so it follows the config's `frontendUrl` when set; `logout()` still POSTs to `serverUrl`.
     */
    public function logoutUrl(TokenSet $tokens): string
    {
        // upstream `getLogoutUrl` 을 쓰지 않는다 — 그것은 인가 요청의 매개변수(state · scope · response_type · approval_prompt ·
        // PKCE challenge)를 싣고 provider 의 state · PKCE verifier 를 갈아 끼웠다. Keycloak 26.6 은 그 state 를 로그아웃 뒤
        // 리다이렉트에 되울렸다(`302 Location: …?state=…`). 엔드포인트는 `OidcEndpoints` 의 것이라 realm 조각도 같다.
        $params = ['client_id' => $this->config->clientId];
        if (\is_string($tokens->idToken) && $tokens->idToken !== '') {
            $params['id_token_hint'] = $tokens->idToken;
        }
        if (\is_string($this->config->redirectUri) && $this->config->redirectUri !== '') {
            $params['post_logout_redirect_uri'] = $this->config->redirectUri;
        }

        // 브라우저가 여는 URL 이라 공개 issuer 아래다 — `endSession()` 은 `logout()` 이 POST 하는 백채널 주소로 남는다.
        return $this->endpoints->issuer() . '/protocol/openid-connect/logout?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    public function logout(#[\SensitiveParameter] string $refreshToken): void
    {
        // 백채널 end_session POST(refresh_token + client creds) — league/stevenmaguire 미제공
        // 응답 본문은 쓰지 않지만 Guzzle 은 그것을 끝까지 받는다(기본 싱크 php://temp — 2 MB 를 넘으면 임시 파일). 그래서 introspect 와
        // 같은 싱크로 상한까지만 받고 판독기로 판정한다(`TokenResponseCap`) — 넘으면 상태와 무관하게 실패다.
        // 시크릿이 없으면(공개 · tls_client_auth) `client_secret` 키째 보내지 않는다 — `client_id` 만(`ClientSecret`).
        $secret = ClientSecret::of($this->config);
        $form = ['client_id' => $this->config->clientId] + ($secret === null ? [] : ['client_secret' => $secret]) + ['refresh_token' => $refreshToken] + ClientAssertion::fields($this->config, $this->endpoints->issuer());
        $sink = TokenResponseCap::sink();
        try {
            $response = $this->http->request('POST', $this->endpoints->endSession(), [
                'form_params' => $form,
                'sink' => $sink,
            ]);
        } catch (ConnectException $e) {
            throw new KeycloakTransportError('logout unreachable', previous: SanitizedCause::of($e));
        } catch (GuzzleException $e) {
            if (TokenResponseCap::overflowed($sink)) {
                throw self::logoutTooLarge();   // curl 이 짧은 쓰기에 끊은 전송(CURLE_WRITE_ERROR) — 오류 상태의 본문 포함
            }
            throw ResponseFailure::of($e, 'logout', withStatus: true);   // 서버가 준 답이면 auth, 응답이 없으면(TLS · 깨진 머리) transport
        } catch (KeycloakException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new KeycloakTransportError('logout failed unexpectedly', previous: SanitizedCause::of($e));
        }
        try {
            $body = TokenResponseCap::read($response->getBody());
        } catch (ResponseStalled) {
            throw new KeycloakTransportError('logout response stalled before its end');   // 끝나지 않은 응답을 성공으로 읽지 않는다
        } catch (\Throwable $e) {
            throw new KeycloakTransportError('logout response could not be read', previous: SanitizedCause::of($e));
        }
        if ($body === null) {
            throw self::logoutTooLarge();
        }
        LogoutAnswer::check($response->getStatusCode());   // 204 만 로그아웃이다 — 가로챈 200 페이지 · 302 는 아니다
    }

    private static function logoutTooLarge(): KeycloakTransportError
    {
        return new KeycloakTransportError(sprintf('logout response exceeds %d bytes', TokenResponseCap::TOKEN_RESPONSE_MAX_BYTES));
    }

    /**
     * ⚠️ `$options` 는 refresh_token·authorization code 를 쥔다 — 이 프레임이 SDK 예외 트레이스의 #0 이다.
     * ⚠️ 하위 예외는 원본이 아니라 `SanitizedCause` 사본으로 단다(그 클래스의 docblock).
     *
     * @param array<string,mixed> $options
     */
    private function getAccessToken(string $grant, #[\SensitiveParameter] array $options = []): AccessToken
    {
        // 이 부여가 보낸 비밀(client secret · PKCE verifier · refresh token · code) — 되울린 `error` 가 이것과 겹치면 코드가
        // 아니다(`OAuthErrorCode`). ⚠️ try 앞에서 모은다 — 오류 분기에 줄을 더하면 그 분기를 치지 않는 통합 실행의 경계
        // 커버리지(줄 하한)가 준다.
        $sent = array_values(array_filter([$this->config->clientSecret, $options['code_verifier'] ?? null, $options['refresh_token'] ?? null, $options['code'] ?? null], \is_string(...)));
        // private_key_jwt — a new client assertion for this grant (`ClientAssertion`); league merges extra options into the form.
        // Before the try: a signing failure is its own auth error, not a token request failure.
        $options += ClientAssertion::fields($this->config, $this->endpoints->issuer());
        try {
            $token = $this->provider->getAccessToken($grant, $options);
        } catch (IdentityProviderException $e) {
            $body = $e->getResponseBody();
            // ⚠️ league 의 메시지는 `error: error_description` 이다 — 설명은 응답 본문이라 IdP 가 토큰을 되울리면
            // 그대로 찍혔다(실측). 메시지에는 OAuth `error` 코드만 싣고(`oauthError` 와 같은 값), 그 코드도 코드
            // 모양이고 보낸 비밀과 겹치지 않을 때만 받는다 — `error` 자리에 토큰을 실어 보내면 공개 프로퍼티째 찍혔다(Grok 레그 실측).
            $oauth = OAuthErrorCode::carried(is_array($body) ? ($body['error'] ?? null) : null, ...$sent);

            throw new KeycloakAuthError('token request rejected' . ($oauth === null ? '' : ': ' . $oauth), oauthError: $oauth, previous: SanitizedCause::of($e));
        } catch (ConnectException $e) {
            throw new KeycloakTransportError('token endpoint unreachable', previous: SanitizedCause::of($e));
        } catch (GuzzleException $e) {
            throw new KeycloakTransportError('token request failed', previous: SanitizedCause::of($e));
        } catch (ResponseTooLarge $e) {
            // 토큰 응답이 상한을 넘었다(`PkceKeycloakProvider`). ⚠️ 원인을 달지 않는다 — 그 예외의 트레이스는 league 의
            // `getAccessToken($grant, $options)` 프레임 인자(refresh_token·code)를 쥔다. 메시지는 SDK 가 만든 것이 전부다.
            throw new KeycloakTransportError($e->getMessage());
        } catch (ResponseStalled) {
            // 토큰 응답이 끝을 알리기 전에 막혔다(`TokenResponseCap::read` — 앞부분으로 판정하지 않는다). 원인을 달지 않는 까닭은 위와 같다.
            throw new KeycloakTransportError('token response stalled before its end');
        } catch (TokenResponseUnusable|TokenResponseRefused $e) {
            // 끝까지 온 응답을 쓸 수 없다 — 쓸 access_token 이 없거나, league 가 거부한 값 · 풀 수 없는 content-coding
            // (`PkceKeycloakProvider`). 메시지는 SDK 가 만든 것이다. 원인을 달지 않는 까닭은 위 둘과 같다.
            throw new KeycloakAuthError($e->getMessage());
        } catch (\UnexpectedValueException $e) {
            // league는 토큰 엔드포인트가 비-JSON/파싱불가 응답을 줄 때 SPL \UnexpectedValueException을
            // 던진다(IdentityProviderException이 아님 — OAuth 에러 바디가 아니라 응답 자체가 깨진 경우).
            // 응답이 끝까지 왔으므로 auth 다 — transport 는 네트워크 실패다. ClientCredentialsTokenProvider 와
            // introspection 의 비-JSON 도 auth 다(아홉 언어 측정·판정: 그 PR 본문 · MalformedTokenResponseTest).
            throw new KeycloakAuthError('token endpoint returned unexpected response', previous: SanitizedCause::of($e));
        } catch (\Throwable $e) {
            // league/oauth2-client 및 그 하위 의존성이 던질 수 있는 그 밖의 미분류 예외까지 전부
            // 여기로 수렴시켜 "getAccessToken을 벗어나는 미분류 하위 예외는 없다" 경계를 보장한다.
            // (KeycloakException pass-through 분기는 넣지 않는다 — $this->provider->getAccessToken()은
            // league의 완전히 타입드된 메서드라 PHPStan이 우리 자신의 예외가 여기서 절대 던져지지 않음을
            // 증명하므로 그 분기는 도달불가 dead catch로 확정 보고된다: catch.neverThrown.)
            throw new KeycloakTransportError('token request failed', previous: SanitizedCause::of($e));
        }
        if (!$token instanceof AccessToken) {
            throw new KeycloakAuthError('unexpected access token implementation');
        }

        return $token;
    }

    /**
     * ⚠️ league 는 `access_token`·`refresh_token` 의 **존재**만 보고(`empty`) 타입은 안 본다 — 숫자·객체가 그대로
     * 실려 `strict_types` 의 `\TypeError` 가 공개 API 로 샜고, 그 트레이스 인자(`$t`)가 토큰 응답 전체를 쥐었다
     * (실측 2026-09-26). `expires_in` 이 소수면 만료 시각도 float 이라 같은 길로 샜다. `TokenSet::fromArray` 와
     * 같은 규칙으로 좁힌다 — access_token 은 강제변환하지 않는다(#481).
     */
    private function toTokenSet(#[\SensitiveParameter] AccessToken $t): TokenSet
    {
        $values = self::stringKeyed($t->getValues());
        $access = self::usableToken($t->getToken());
        if ($access === null) {
            throw new KeycloakAuthError('token response has no usable access_token');
        }
        $refresh = $t->getRefreshToken();
        $expires = self::toIntOrNull($t->getExpires());

        return new TokenSet(
            accessToken: $access,
            tokenType: isset($values['token_type']) ? self::toStr($values['token_type']) : 'Bearer',
            expiresIn: $expires !== null ? max(0, $expires - \time()) : 0,
            refreshToken: $refresh === null ? null : self::toStr($refresh),
            idToken: isset($values['id_token']) ? self::toStr($values['id_token']) : null,
            scope: isset($values['scope']) ? self::toStr($values['scope']) : null,
            expiresAt: $expires,
        );
    }

    /** 비어 있지 않은 문자열만 — `toStr` 처럼 숫자를 문자열로 바꾸지 않는다(쓸 수 없는 토큰이 된다). */
    private static function usableToken(#[\SensitiveParameter] mixed $v): ?string
    {
        return \is_string($v) && $v !== '' ? $v : null;
    }

    private static function toIntOrNull(mixed $v): ?int
    {
        return match (true) {
            \is_int($v) => $v,
            \is_float($v) => (int) $v,
            default => null,
        };
    }

    /** mixed 값을 문자열로 안전하게 좁힌다(신뢰된 OAuth 응답의 스칼라 값만 통과). */
    private static function toStr(mixed $v, string $default = ''): string
    {
        return match (true) {
            \is_string($v) => $v,
            \is_int($v), \is_float($v), \is_bool($v) => (string) $v,
            default => $default,
        };
    }

    /**
     * json_decode(..., true)/league getValues()의 배열은 키 타입이 array-key(int|string)로만 추론된다.
     * 신뢰된 OAuth/introspection 응답의 키는 항상 문자열이므로 정수 키(있다면)를 걸러 string-keyed로 좁힌다
     * (JwtValidator/JwksStore의 stringKeyed와 동일 패턴 — 로컬 헬퍼로 중복 유지, 공용화는 범위 밖).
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
