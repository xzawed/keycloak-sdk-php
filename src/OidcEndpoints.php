<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

use Xzawed\Keycloak\Internal\RealmSegment;

/**
 * The realm's OIDC URLs. `issuer()` and `authorization()` are browser-facing and come from the config's `frontendUrl`
 * when it is set; every other endpoint is one the SDK sends requests to and always comes from `serverUrl`.
 */
final class OidcEndpoints
{
    /** serverUrl 의 issuer — SDK 가 요청을 보내는 엔드포인트(token · introspection · end-session · JWKS)의 기반. */
    private string $base;

    /** 토큰 `iss` 와 대조하는 issuer · 브라우저 인가 URL 의 기반 — frontendUrl 이 있으면 그것, 없으면 `$base` 와 같다. */
    private string $issuer;

    public function __construct(KeycloakConfig $config)
    {
        // Keycloak 의 issuer 형태(realm 이름의 UTF-8 퍼센트 인코딩, `'` 는 그대로) — 모든 OIDC URL 과 iss 대조가 이것에서 나온다(`RealmSegment`).
        $this->base = RealmSegment::issuer($config->serverUrl, $config->realm);
        // 백채널 기반은 절대 공개 issuer 에서 만들지 않는다 — 둘을 따로 둔다(등록부 public-internal-url-split-absent).
        $frontendUrl = $config->frontendUrl();
        $this->issuer = $frontendUrl === null ? $this->base : RealmSegment::issuer($frontendUrl, $config->realm);
    }

    public function issuer(): string
    {
        return $this->issuer;
    }

    public function token(): string
    {
        return $this->base . '/protocol/openid-connect/token';
    }

    public function authorization(): string
    {
        return $this->issuer . '/protocol/openid-connect/auth';
    }

    public function introspection(): string
    {
        return $this->base . '/protocol/openid-connect/token/introspect';
    }

    public function endSession(): string
    {
        return $this->base . '/protocol/openid-connect/logout';
    }

    public function jwks(): string
    {
        return $this->base . '/protocol/openid-connect/certs';
    }
}
