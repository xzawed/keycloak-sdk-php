<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Internal\ClientAssertionKey;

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
 * - `privateKeyJwt()` — OIDC Core §9 / RFC 7523 `private_key_jwt`: the client authenticates with a JWT it signs with its
 *   private key (Keycloak's "Signed JWT" authenticator). Every request that identifies the client sends the form fields
 *   `client_assertion_type` + `client_assertion` (a new assertion each time) and no `client_secret` and no `Authorization`
 *   header, and the admin facade no longer needs a secret. A `clientSecret` alongside it is a configuration error.
 *
 * Instances come only from the static factories (the constructor is private), so further methods can be added without a
 * breaking change. A `privateKeyJwt()` value holds the parsed key, never the PEM: the dump family shows the method, the
 * algorithm and the key id only, and `serialize()` refuses it (PHP cannot serialize an `OpenSSLAsymmetricKey`).
 */
final class ClientAuthentication
{
    private const TLS_CLIENT_AUTH = 'tls_client_auth';

    private const PRIVATE_KEY_JWT = 'private_key_jwt';

    private function __construct(
        private readonly string $method,
        private readonly ?ClientAssertionKey $key = null,
    ) {}

    /** RFC 8705 §2 — the client authenticates by its TLS client certificate. */
    public static function tlsClientAuth(): self
    {
        return new self(self::TLS_CLIENT_AUTH);
    }

    /**
     * OIDC Core §9 `private_key_jwt` — the client authenticates with an assertion signed by this key. Each assertion's
     * header carries `alg` (and `kid` when `$keyId` is given); its claims are exactly `iss` = `sub` = `clientId`, `aud` =
     * the realm issuer (the `frontendUrl` one when set — the issuer tokens are validated against), a random `jti`, `iat` =
     * now and `exp` = `iat` + 60.
     *
     * The key is parsed and checked here, once; each failure throws KeycloakConfigError with a fixed message that quotes
     * no part of the key, in this order:
     * 1. `$algorithm` is not one of RS256 · RS384 · RS512 · PS256 · PS384 · PS512 · ES256 · ES384 (exact case) —
     *    `private_key_jwt algorithm must be one of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384`;
     * 2. `$privateKeyPem`, with surrounding whitespace trimmed, is not exactly one unencrypted PKCS#8
     *    `-----BEGIN PRIVATE KEY-----` block and nothing else —
     *    `private_key_jwt key must be an unencrypted PKCS#8 PEM private key (convert with: openssl pkcs8 -topk8 -nocrypt)`;
     * 3. the key type does not fit the algorithm (RS* · PS* need an RSA key, ES256 · ES384 an EC key on P-256 · P-384; any
     *    other family — Ed25519, X25519, DSA, an RSASSA-PSS-only key — fits none) —
     *    `private_key_jwt key does not match algorithm <ALG>`;
     * 4. an RSA key under 2048 bits — `private_key_jwt RSA key must be at least 2048 bits`;
     * 5. `$keyId` is `""` — `private_key_jwt keyId must not be empty`.
     *
     * @param string $privateKeyPem The client's private key, unencrypted PKCS#8 PEM — not kept, only the parsed key is.
     * @param string|null $keyId The `kid` header the client's registered key has in Keycloak, or null for none.
     * @throws KeycloakConfigError
     */
    public static function privateKeyJwt(#[\SensitiveParameter] string $privateKeyPem, string $algorithm = 'RS256', ?string $keyId = null): self
    {
        return new self(self::PRIVATE_KEY_JWT, ClientAssertionKey::parse($privateKeyPem, $algorithm, $keyId));
    }

    /** The OAuth registry name of the method — `"tls_client_auth"` or `"private_key_jwt"`. */
    public function method(): string
    {
        return $this->method;
    }

    /**
     * The dump family shows the method and, for `private_key_jwt`, the algorithm and key id — never the key.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['method' => $this->method] + ($this->key === null ? [] : ['algorithm' => $this->key->algorithm(), 'keyId' => $this->key->keyId()]);
    }
}
