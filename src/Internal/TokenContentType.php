<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use Xzawed\Keycloak\Exception\KeycloakAuthError;

/**
 * A 200 token response is used only when it is labelled `application/json` (RFC 6749 §5.1). @internal
 *
 * league parses a token body whatever its label (JSON, form-encoded, a JWT), and the provider decoded it as JSON without
 * looking — a `text/plain` or unlabelled 200 was returned as a token (measured on main 9b1b097d: `TokenContentTypeTest`
 * d2 · d4). The three grants (`PkceKeycloakProvider::checkResponse`), `ClientCredentialsTokenProvider`, the admin lane's
 * own grant (`BearerToken::grantMiddleware`) and introspection (`AuthClient::introspect`) ask this one predicate, after the
 * error response is judged — an error status and a 200 carrying `error` carry their code whatever the label. The value
 * received is never quoted. (Admin and introspection took such a 200 too — measured on main 7d942fe2.)
 */
final class TokenContentType
{
    /** The end of the message such a response fails with — the nine lanes end it the same way. */
    public const REFUSED = 'token response Content-Type is not application/json';

    /** The same for an introspection response — the nine lanes end it the same way. */
    private const REFUSED_INTROSPECTION = 'introspection response Content-Type is not application/json';

    /**
     * Whether the media type — the text before the first `;`, SP · HTAB trimmed — is `application/json`, ASCII case ignored.
     * No header (`''`) is not. `strtolower` is ASCII-only since PHP 8.2.
     *
     * ⚠️ A value holding a comma anywhere is not — inside a quoted-string too (no scanner; registry
     * `content-type-duplicate-divergent`). Every caller passes `getHeaderLine('Content-Type')`: the field value as RFC 9110
     * §5.3 combines it, every line in order joined with `", "` (Guzzle's curl and stream handlers keep each line —
     * `RepeatedMemberNameTest::testDuplicateContentTypeBothHandlersJoinTheLines`). Only the text before the first `;` was
     * judged, so lines `application/json; charset=utf-8` + `text/plain` and one line `application/json; x="a,b"` were used
     * (measured on main f8b514c6).
     */
    public static function isJson(string $contentType): bool
    {
        return !str_contains($contentType, ',') && strtolower(trim(explode(';', $contentType, 2)[0], " \t")) === 'application/json';
    }

    /**
     * An introspection 200 that is no error response is a result only when `isJson` — else `KeycloakAuthError`, no code.
     * `AuthClient::introspect` asks before it reads the body, so a non-JSON body gets this refusal too. The refusal lives here,
     * not there: `AuthClient` is measured by the integration run only, and a real Keycloak never takes this branch.
     */
    public static function requireIntrospectionJson(string $contentType): void
    {
        if (!self::isJson($contentType)) {
            throw new KeycloakAuthError('introspection failed: ' . self::REFUSED_INTROSPECTION);
        }
    }
}
