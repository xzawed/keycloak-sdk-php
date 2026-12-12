<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

use Xzawed\Keycloak\Internal\RealmSegment;

final class OidcEndpoints
{
    private string $base;

    public function __construct(KeycloakConfig $config)
    {
        // Keycloak 의 issuer 형태(realm 이름의 UTF-8 퍼센트 인코딩, `'` 는 그대로) — 모든 OIDC URL 과 iss 대조가 이것에서 나온다(`RealmSegment`).
        $this->base = RealmSegment::issuer($config->serverUrl, $config->realm);
    }

    public function issuer(): string
    {
        return $this->base;
    }

    public function token(): string
    {
        return $this->base . '/protocol/openid-connect/token';
    }

    public function authorization(): string
    {
        return $this->base . '/protocol/openid-connect/auth';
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
