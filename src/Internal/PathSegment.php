<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use Xzawed\Keycloak\Exception\KeycloakTransportError;

/**
 * A caller value the admin facade puts into the URL path — an id, a role name, a realm name — becomes exactly one path
 * segment here. All fifteen facade methods that do so (get · update · delete × users · clients · groups · roles · realms)
 * go through `of()`, and so do the clients · realms `import` re-reads (by the body id · realm name, checked before the
 * POST); the config realm, query parameters and `raw()` do not.
 *
 * ⚠️ fschmtt drops the value into its path template as is, and the HTTP client resolves dot segments: `users()->delete('..')`
 * was sent as `DELETE /admin/realms/<realm>/`, which Keycloak 26.6 answers with 204 by **deleting the realm**. curl reads
 * `%2E` as a dot there too (`.%2E` reached the realm path the same way), and `/ ? #` went out raw, so `x/../..`-style values
 * reached other admin paths (`AdminPathSegmentTest`).
 *
 * So `.` and `..` — exactly those strings — are refused before any request, with the transport error and message the nine
 * lanes share and no cause (the value is not quoted). Anything else is `rawurlencode`d: its UTF-8 bytes, every byte outside
 * RFC 3986 unreserved (`A-Z a-z 0-9 - . _ ~`) as an uppercase `%XX`. fschmtt and Guzzle send that segment unchanged — `%2F`
 * stays, `%25` is not doubled, nothing is decoded — and it is never a dot segment (`...` is a legal one, sent as is). The
 * empty string stays empty, as before (out of scope: Keycloak answers the collection path).
 *
 * @internal
 */
final class PathSegment
{
    public const MESSAGE = 'admin request failed: a path segment cannot be "." or ".."';

    public static function of(string $value): string
    {
        if ($value === '.' || $value === '..') {
            throw new KeycloakTransportError(self::MESSAGE);
        }

        return rawurlencode($value);
    }
}
