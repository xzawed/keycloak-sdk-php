<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

/**
 * The realm's issuer — `{serverUrl}/realms/{segment}`, the exact string Keycloak puts in a token's `iss` and in discovery's
 * `issuer` — and the base every OIDC endpoint hangs off (`OidcEndpoints`, and the league provider's own token ·
 * authorization · logout URLs through `PkceKeycloakProvider::getBaseUrlWithRealm()`).
 *
 * The segment is the realm name's UTF-8 bytes with `A-Z a-z 0-9 - . _ ~ '` kept and every other byte as an uppercase
 * `%XX` (measured against Keycloak 26.6: `my realm` → `my%20realm`, `%2e%2e` → `%252e%252e`, `s'` → `s'`). ⚠️ Before,
 * the raw realm went in: every token of such a realm failed the issuer check, and Guzzle folded `%2e%2e` in the token URL
 * to `/protocol/openid-connect/token`. ⚠️ Never percent-encode an unreserved byte — Keycloak answers `%41` · `%2e` in the
 * path with 400 `missingNormalization`. The configured realm is a NAME: a pre-encoded `my%20realm` is encoded again.
 *
 * Not `PathSegment` (the admin paths): that one encodes `'` and must stay byte-identical. `rawurlencode` here too, not
 * `mb_*` — ext-mbstring is not a required extension.
 *
 * @internal
 */
final class RealmSegment
{
    public static function of(string $realm): string
    {
        return str_replace('%27', "'", rawurlencode($realm));
    }

    /** `$serverUrl` exactly as given (its trailing-slash handling is `KeycloakConfig`'s) + `/realms/` + the segment. */
    public static function issuer(string $serverUrl, string $realm): string
    {
        return $serverUrl . '/realms/' . self::of($realm);
    }
}
