<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use Xzawed\Keycloak\JwtValidator;

/**
 * A usable 200 token response whose `id_token` is a string of more bytes than the validator's cap (`JwtValidator::JWT_MAX_BYTES`,
 * with its `>`) is refused before anything decodes that id_token — with or without an expected nonce. @internal
 *
 * Without a nonce the three grants, `ClientCredentialsTokenProvider` and the admin lane's own grant passed such an id_token on
 * undecoded; with one, `AuthClient::exchangeCode()` refused it through the validator (`invalid id_token: token exceeds 256000
 * bytes` — measured on a4966771). Each caller asks after its error, Content-Type and unusable-body checks and before it reads a
 * token: `PkceKeycloakProvider::checkResponse`, `ClientCredentialsTokenProvider` and `BearerToken::grantMiddleware`. An id_token
 * that is absent, null or no string is not this rule; an introspection response carries none.
 */
final class IdTokenCap
{
    /** Why — as `TokenResponseRefused` takes it (it puts `token response ` in front). */
    public const WHY = 'id_token exceeds ' . JwtValidator::JWT_MAX_BYTES . ' bytes';

    /** The end of the message such a response fails with — the nine lanes end it the same way. */
    public const REFUSED = 'token response ' . self::WHY;

    /** Whether the decoded token response `$json` carries a string `id_token` of more bytes than the cap. */
    public static function exceeds(#[\SensitiveParameter] mixed $json): bool
    {
        $idToken = \is_array($json) ? $json['id_token'] ?? null : null;

        return \is_string($idToken) && \strlen($idToken) > JwtValidator::JWT_MAX_BYTES;
    }
}
