<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use Xzawed\Keycloak\KeycloakConfig;

/**
 * The client secret the requests send, or null when none is configured — null and `""` are both "none" (the admin
 * refusal always read `""` so). With none, every request that identifies the client sends `client_id` as a form field and
 * no `client_secret` field and no `Authorization` header: Keycloak 26.6 accepts that from a public client and from a
 * `client-x509` (tls_client_auth) one, and refuses Basic `id:` from the latter (`TlsClientAuthTest`). `KeycloakConfig`
 * refuses a non-empty secret with any `clientAuthentication` (tls_client_auth · private_key_jwt), so this is null there. @internal
 */
final class ClientSecret
{
    public static function of(KeycloakConfig $config): ?string
    {
        $secret = $config->clientSecret;

        return $secret === null || $secret === '' ? null : $secret;
    }
}
