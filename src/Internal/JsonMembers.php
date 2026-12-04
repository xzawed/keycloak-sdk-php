<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use Xzawed\Keycloak\Exception\KeycloakAuthError;

/**
 * A token or introspection body in which some JSON object names a member more than once cannot be used (RFC 7493 §2.3 —
 * names compared after unescaping, so `"active"` is `"active"`; at any depth, inside arrays too; the same name in
 * different objects is no repeat). @internal
 *
 * `json_decode` keeps the last value — measured on main aa0a5339: `"active":false,…,"active":true` read active, of two
 * `access_token`s the second was returned (and the admin request went out with it), and an error status naming `error` twice
 * carried the last one as the OAuth code. Now a 200 such body is refused like one that is not UTF-8 — the grants
 * (`PkceKeycloakProvider`), the provider (`ClientCredentialsTokenProvider`), the admin grant (`BearerToken::grantMiddleware`)
 * and introspection (`requireUniqueIntrospection`), each after the error response and the Content-Type are judged — and at
 * any other status it carries no code (`decode` — the three error-status readers: `ResponseFailure`, `ErrorTranslation` and
 * the two status paths above). A name or a value from the body is never quoted.
 *
 * ⚠️ The decoded array cannot tell — it already folded the repeat. The scan (`namesAMemberTwice`) walks the text itself,
 * string-aware, and only text that is JSON (`json_validate`): a body that does not parse is not this family (a repeat seen in
 * it is no verdict), and `json_decode` already refuses one that is not UTF-8 or holds an unpaired surrogate escape
 * (`JSON_ERROR_UTF8` · `JSON_ERROR_UTF16`) — so a body failing those and this one fails as before.
 */
final class JsonMembers
{
    /** The end of the message a 200 token response naming a member twice fails with — the nine lanes end it the same way. */
    public const REFUSED_TOKEN = 'token response names a member more than once';

    /** The same for an introspection response. */
    private const REFUSED_INTROSPECTION = 'introspection response names a member more than once';

    /** Every byte the scan stops at outside a string — a string's start and the structure around a member name. */
    private const STRUCTURE = '"{}[],';

    /**
     * `json_decode($json, true)` — or `null` when some object in it names a member twice, so no member of such a body (an
     * `error` least of all) is read.
     */
    public static function decode(#[\SensitiveParameter] string $json): mixed
    {
        $value = json_decode($json, true);

        return \is_array($value) && self::scan($json) ? null : $value;
    }

    /** Whether `$json` is JSON in which some object names a member more than once (names compared after unescaping). */
    public static function namesAMemberTwice(#[\SensitiveParameter] string $json): bool
    {
        return json_validate($json) && self::scan($json);
    }

    /**
     * An introspection 200 naming a member twice is no result — `KeycloakAuthError`, no code. `AuthClient::introspect` asks
     * after the error response and the Content-Type; the refusal lives here because `AuthClient` is measured by the
     * integration run only and a real Keycloak never takes this branch (`TokenContentType::requireIntrospectionJson` is the
     * same). ⚠️ The body is a sensitive parameter — the refusal's trace holds this frame, and the body is the token's claims.
     */
    public static function requireUniqueIntrospection(#[\SensitiveParameter] string $body): void
    {
        if (self::namesAMemberTwice($body)) {
            throw new KeycloakAuthError('introspection failed: ' . self::REFUSED_INTROSPECTION);
        }
    }

    /**
     * The scan over text that is JSON. `$names` holds the names the innermost open object has seen (`null` inside an array or
     * at the top) and `$outer` those of the containers around it. A string right after `{` or after an object's `,` is a
     * member name: it is unescaped with `json_decode` and looked up in `$names` (each key prefixed, so PHP never turns a
     * numeric name into an integer key). Every other string is skipped whole, escapes included — a `{` or a `"` inside one is
     * never structure.
     */
    private static function scan(string $json): bool
    {
        /** @var list<array<string, true>|null> $outer */
        $outer = [];
        /** @var array<string, true>|null $names */
        $names = null;
        $name = false;
        $n = \strlen($json);
        for ($i = strcspn($json, self::STRUCTURE); $i < $n; $i += 1 + strcspn($json, self::STRUCTURE, $i + 1)) {
            $c = $json[$i];
            if ($c === '"') {
                $end = self::stringEnd($json, $i);
                if ($name && $names !== null) {
                    $key = json_decode(substr($json, $i, $end - $i + 1));
                    $key = 'k' . (\is_string($key) ? $key : '');
                    if (isset($names[$key])) {
                        return true;
                    }
                    $names[$key] = true;
                }
                $name = false;
                $i = $end;
            } elseif ($c === '{' || $c === '[') {
                $outer[] = $names;
                $names = $c === '{' ? [] : null;
                $name = $c === '{';
            } elseif ($c === ',') {
                $name = $names !== null;
            } else {
                $names = array_pop($outer);
                $name = false;
            }
        }

        return false;
    }

    /** The offset of the `"` that closes the string opened at `$at` — the text is JSON, so there is one. */
    private static function stringEnd(string $json, int $at): int
    {
        $i = $at + 1;
        while (true) {
            $i += strcspn($json, '"\\', $i);
            if ($json[$i] === '"') {
                return $i;
            }
            $i += 2;   // an escape — the escaped byte is never the closing quote
        }
    }
}
