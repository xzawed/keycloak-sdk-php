<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\NetworkExceptionInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Xzawed\Keycloak\Token\TokenSet;
use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\Exception\SanitizedCause;
use Xzawed\Keycloak\Internal\BearerToken;
use Xzawed\Keycloak\Internal\ClientAssertion;
use Xzawed\Keycloak\Internal\ClientSecret;
use Xzawed\Keycloak\Internal\IdTokenCap;
use Xzawed\Keycloak\Internal\JsonMembers;
use Xzawed\Keycloak\Internal\OAuthErrorCode;
use Xzawed\Keycloak\Internal\ResponseFailure;
use Xzawed\Keycloak\Internal\ResponseStalled;
use Xzawed\Keycloak\Internal\TokenContentType;
use Xzawed\Keycloak\Internal\TokenResponseCap;

final class ClientCredentialsTokenProvider implements TokenProvider
{
    private ?TokenSet $cached = null;

    public function __construct(
        private readonly KeycloakConfig $config,
        private readonly OidcEndpoints $endpoints,
        private readonly ClientInterface $http,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly StreamFactoryInterface $streamFactory,
    ) {}

    /**
     * ⚠️ The dump family reads the properties directly, so the cached `TokenSet` and the nested `KeycloakConfig` get
     * printed as they are (measured 2026-09-12: `var_dump($provider)` printed the access token and `clientSecret`
     * **both verbatim**). ⚠️ **The presence or absence of the cache is kept** — printing `***` for an empty cache would
     * be a false signal that "a token is held".
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'config' => $this->config,
            'cached' => $this->cached === null ? null : '***',
            'endpoints' => $this->endpoints,
        ];
    }

    public function getToken(): string
    {
        if ($this->cached !== null && !$this->cached->isExpired(skew: $this->lead($this->cached))) {
            return $this->cached->accessToken;
        }
        $this->cached = $this->fetch();
        return $this->cached->accessToken;
    }

    /**
     * How long before its expiry a cached token is replaced: `clockSkew` while `expires_in` is longer, else half of
     * `expires_in` (whole seconds) — with `clockSkew` alone a token living no longer than it was never cached, and every
     * call granted anew. No `expires_in` (`expiresAt` null) is always expired, whatever the lead.
     */
    private function lead(TokenSet $token): int
    {
        $skew = $this->config->clockSkew;

        return $token->expiresIn <= 0 || $token->expiresIn > $skew ? $skew : intdiv($token->expiresIn, 2);
    }

    private function fetch(): TokenSet
    {
        // scope 는 `AuthClient::clientCredentialsToken()` 과 같은 규칙이다 — 설정한 scopes 가 없으면([]) 매개변수째 보내지
        // 않는다(등록부 client-credentials-implemented-twice · `ClientCredentialsParityTest`). 예전에는 `scope=` 를 보냈다.
        // 클라이언트 인증은 본문이다 — 시크릿이 없으면(공개 · tls_client_auth) `client_secret` 키째 빼고 `client_id` 만(`ClientSecret`).
        $params = ['grant_type' => 'client_credentials', 'client_id' => $this->config->clientId];
        $secret = ClientSecret::of($this->config);
        if ($secret !== null) {
            $params['client_secret'] = $secret;
        }
        if ($this->config->scopes !== []) {
            $params['scope'] = implode(' ', $this->config->scopes);
        }
        // private_key_jwt — a new client assertion for every grant, never cached (`ClientAssertion`).
        $params += ClientAssertion::fields($this->config, $this->endpoints->issuer());
        $body = http_build_query($params);
        $request = $this->requestFactory->createRequest('POST', $this->endpoints->token())
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody($this->streamFactory->createStream($body));
        try {
            $response = $this->http->sendRequest($request);
        } catch (NetworkExceptionInterface $e) {
            throw new KeycloakTransportError('token endpoint unreachable', previous: SanitizedCause::of($e));
        } catch (ClientExceptionInterface $e) {
            if (ResponseFailure::undecodable($e)) {
                // 머리와 본문은 왔는데 content-coding 을 풀 수 없다 — 끝까지 온 응답이 쓸 수 없다(auth, `ResponseFailure`).
                throw new KeycloakAuthError('client-credentials failed: the token response could not be decoded', previous: SanitizedCause::of($e));
            }
            throw new KeycloakTransportError('token request failed', previous: SanitizedCause::of($e));
        } catch (\Throwable $e) {
            // PSR-18 밖 예외(계약을 어긴 주입 클라이언트·미들웨어)도 미분류로 새지 않는다 — AuthClient 와 같은 수렴.
            throw new KeycloakTransportError('token request failed unexpectedly', previous: SanitizedCause::of($e));
        }
        // ⚠️ 상한은 **읽기**에만 건다 — PSR-18 `sendRequest()` 에는 요청별 옵션이 없고 클라이언트는 소비자가 주입한다. 그 클라이언트가
        // 본문을 이미 다 받아 두었어도(Guzzle 은 php://temp 에 받는다 — 2 MB 를 넘으면 임시 파일) 쥐는 메모리는 상한까지다. 전송 자체를
        // 끊는 싱크는 `AuthClient`(league·introspect)와 admin 레인에만 있다(`TokenResponseCap`).
        try {
            $raw = TokenResponseCap::read($response->getBody());
        } catch (ResponseStalled) {
            throw new KeycloakTransportError('token response stalled before its end');   // 주입 전송의 지연 본문 — 앞부분으로 판정하지 않는다
        } catch (\Throwable $e) {
            throw new KeycloakTransportError('token response could not be read', previous: SanitizedCause::of($e));
        }
        if ($raw === null) {
            throw new KeycloakTransportError(sprintf('token response exceeds %d bytes', TokenResponseCap::TOKEN_RESPONSE_MAX_BYTES));
        }
        // 같은 이름을 두 번 실은 객체가 있으면 아무 멤버도 읽지 않는다(`JsonMembers::decode` → null — 오류 상태도 코드가 없다).
        $json = JsonMembers::decode($raw);
        // 200 이어도 `error` 를 실은 본문은 오류 응답이다(`OAuthErrorCode::isErrorResponse`) — 옆의 access_token 을 보기 전에 판정해
        // 그 토큰은 돌려주지도 캐시하지도 않는다.
        if ($response->getStatusCode() !== 200 || OAuthErrorCode::isErrorResponse($json)) {
            // ⚠️ `error` 도 응답 본문이다 — 코드 모양이고 보낸 시크릿과 겹치지 않을 때만 공개 프로퍼티로 싣는다(`OAuthErrorCode`).
            $oauth = OAuthErrorCode::carried(is_array($json) ? ($json['error'] ?? null) : null, $this->config->clientSecret);

            throw new KeycloakAuthError('client-credentials failed', oauthError: $oauth);
        }
        // 오류 응답이 아닌 200 은 `application/json` 일 때만 토큰이다(`TokenContentType` — 그랜트 셋과 한 판정) — 캐시하지 않는다.
        // 본문이 무엇이든 그렇다 — JSON 이 아닌 `text/plain` 도 이 거부다(예전에는 「client-credentials failed」, 실측 main aa0a5339).
        if (!TokenContentType::isJson($response->getHeaderLine('Content-Type'))) {
            throw new KeycloakAuthError('client-credentials failed: ' . TokenContentType::REFUSED);
        }
        // 그다음 검증기의 상한을 넘는 id_token — 토큰을 읽기 전이다(`IdTokenCap`, 캐시하지 않는다).
        if (IdTokenCap::exceeds($json)) {
            throw new KeycloakAuthError('client-credentials failed: ' . IdTokenCap::REFUSED);
        }
        if (!is_array($json) || !isset($json['access_token'])) {
            $why = JsonMembers::namesAMemberTwice($raw) ? ': ' . JsonMembers::REFUSED_TOKEN : '';

            throw new KeycloakAuthError('client-credentials failed' . $why);
        }
        $set = TokenSet::fromArray(self::stringKeyed($json));
        // Bearer 문법(`BearerToken`) — 밖이면 캐시하지 않는다(다음 호출이 다시 묻는다). 안이면 다듬은 값을 캐시한다.
        $token = BearerToken::sendable($set->accessToken);
        if ($token === null) {
            throw new KeycloakAuthError(BearerToken::PROVIDER_REFUSED);
        }

        return $token === $set->accessToken ? $set : new TokenSet(
            accessToken: $token,
            tokenType: $set->tokenType,
            expiresIn: $set->expiresIn,
            refreshToken: $set->refreshToken,
            idToken: $set->idToken,
            scope: $set->scope,
            expiresAt: $set->expiresAt,
        );
    }

    /**
     * json_decode(..., true)의 배열은 키 타입이 array-key(int|string)로만 추론된다.
     * 신뢰된 OAuth 토큰 응답은 항상 문자열 키이므로 정수 키(있다면)를 걸러 string-keyed로 좁힌다.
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
