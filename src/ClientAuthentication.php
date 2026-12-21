<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

/**
 * How the client authenticates to Keycloak when that is not a client secret — set as `KeycloakConfig`'s
 * `clientAuthentication`. Unset (null) is the default: a configured `clientSecret` goes where it always went, and with none
 * the client sends only its `client_id`.
 *
 * - `tlsClientAuth()` — RFC 8705 §2 `tls_client_auth`: a confidential client that authenticates by the TLS client
 *   certificate on the connection (Keycloak's `client-x509` authenticator). Every request that identifies the client sends
 *   `client_id` as a form field and no `client_secret` and no `Authorization` header, and the admin facade no longer needs a
 *   secret. The certificate is `KeycloakConfig`'s `tlsClientCert`, or one a mesh or a proxy presents — the SDK does not
 *   require it to be configured. A `clientSecret` alongside it is a configuration error.
 *
 * Instances come only from the static factories (the constructor is private), so further methods can be added without a
 * breaking change.
 */
final class ClientAuthentication
{
    private const TLS_CLIENT_AUTH = 'tls_client_auth';

    private function __construct(private readonly string $method) {}

    /** RFC 8705 §2 — the client authenticates by its TLS client certificate. */
    public static function tlsClientAuth(): self
    {
        return new self(self::TLS_CLIENT_AUTH);
    }

    /** The RFC 8705 / OAuth registry name of the method — `"tls_client_auth"`. */
    public function method(): string
    {
        return $this->method;
    }
}
