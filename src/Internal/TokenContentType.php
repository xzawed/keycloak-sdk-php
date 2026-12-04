<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

/**
 * A 200 token response is used only when it is labelled `application/json` (RFC 6749 §5.1). @internal
 *
 * league parses a token body whatever its label (JSON, form-encoded, a JWT), and the provider decoded it as JSON without
 * looking — a `text/plain` or unlabelled 200 was returned as a token (measured on main 9b1b097d: `TokenContentTypeTest`
 * d2 · d4). The three grants (`PkceKeycloakProvider::checkResponse`) and `ClientCredentialsTokenProvider` ask this one
 * predicate, after the error response is judged — an error status and a 200 carrying `error` carry their code whatever the
 * label. The value received is never quoted.
 */
final class TokenContentType
{
    /** The end of the message such a response fails with — the nine lanes end it the same way. */
    public const REFUSED = 'token response Content-Type is not application/json';

    /**
     * Whether the media type — the text before the first `;`, SP · HTAB trimmed — is `application/json`, ASCII case ignored.
     * No header (`''`) is not. `strtolower` is ASCII-only since PHP 8.2.
     */
    public static function isJson(string $contentType): bool
    {
        return strtolower(trim(explode(';', $contentType, 2)[0], " \t")) === 'application/json';
    }
}
