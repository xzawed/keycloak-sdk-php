<h1 align="center"><img src="https://raw.githubusercontent.com/xzawed/KeyCloakSDK/main/docs/assets/readme/php/hero.svg" alt="Keycloak SDK for PHP — get a token, validate it, sign users in and call the Keycloak Admin REST API, behind one facade" width="100%"></h1>

<p align="center"><b>Keycloak authentication and administration for PHP — one facade, safe by default.</b></p>

> **`1.7.0` is on Packagist** — where `ext-curl` is enabled, `composer require xzawed/keycloak-sdk` resolves it under Composer's default `minimum-stability: stable`. A minor release on top of `1.6.0`. **Added**: `frontendUrl`, a public URL for deployments where the app reaches Keycloak at an internal address while browsers and the token's `iss` use a public one — the expected issuer and the authorization URL use it, every request the SDK sends still goes to `serverUrl`; `tlsCaFile` · `tlsClientCert` · `tlsClientKey`, a private CA and a client certificate (mTLS) for every request the SDK sends; two ways for a confidential client to authenticate without a secret, `ClientAuthentication::tlsClientAuth()` (RFC 8705) and `ClientAuthentication::privateKeyJwt($pem)` (RFC 7523); `users()->findByUsername()`, which returns the one user whose username matches exactly, `null` when there is none, and throws `KeycloakConflictError` (409) instead of picking when two come back; a PSR-16 cache for the JWKS document, passed as `KeycloakClient::create($config, $jwksCache)` (or `JwksStore`'s `cache:`), so under PHP-FPM the first validation of each request no longer fetches the JWKS again (⚠️ anyone who can write that cache can plant a signing key — use a cache only your application writes); and `KeycloakConfig`'s `adminServerVersion` (default `'26.6.0'`), so the admin facade no longer calls `GET /admin/serverinfo` and works for a service account that has `manage-users` without `manage-realm`. **Security**: the `guzzlehttp/guzzle` floor is now `^7.19.1` — below it, Guzzle on a CLI application server used an incoming `Proxy` request header as its HTTP proxy (GHSA-jxpx-53gf-mvvw, high). It also carries 7 more security fixes and 20 fixes. ⚠️ Behaviour that changed: `introspect()` no longer sends `token_type_hint`; `logoutUrl()` adds only `client_id`, `id_token_hint` and `post_logout_redirect_uri`; the SDK's Guzzle clients open a new connection for every POST, so a POST cut off after it was sent is not sent twice; an admin facade request that gets HTTP 401 drops the cached admin token; `KeycloakConfig` checks and canonicalises `serverUrl` and refuses a `signatureAlgorithms` name the validator cannot use; `createAuthorizationRequest()` always puts `openid` first in `scope`; and a realm name you set already percent-encoded (`my%20realm`) is now encoded again — set the realm name as is. Read the [CHANGELOG](https://github.com/xzawed/KeyCloakSDK/blob/main/CHANGELOG.md) before you upgrade.
>
> `1.6.0` was a minor release on top of `1.5.2`: it adds `AuthClient::validateIdToken()`, carries security fixes, and changes behaviour in places — read [Upgrading from `1.0.0`](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#upgrading-from-100) and the [CHANGELOG](https://github.com/xzawed/KeyCloakSDK/blob/main/CHANGELOG.md) before you upgrade.

> [!CAUTION]
> **Upgrade now if your app passes user input as an id or name to the admin API.** Up to `1.5.2` the admin facade put that value into the request path as is, and the HTTP client folded a `..` segment — `users()->delete('..')` sent `DELETE /admin/realms/<realm>/`, and Keycloak 26.6 answers that request by **deleting the realm**. `1.6.0` refuses `.` and `..` before any request and sends every other value as one encoded path segment.

<div align="center">

![License](https://img.shields.io/badge/license-Apache--2.0-blue) ![PHP CI](https://github.com/xzawed/KeyCloakSDK/actions/workflows/php-ci.yml/badge.svg?branch=main)

**[Install](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#install)** · **[Quick start](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#quick-start)** · **[Sign users in](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#sign-users-in)** · **[Auth API](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#auth-api)** · **[Admin API](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#admin-api)** · **[Security](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#security-defaults)** · **[Errors](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#errors)** · **[Upgrading](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#upgrading-from-100)**

</div>

## What it does

<table>
<tr>
<td width="50%" valign="top">

**🔑 Tokens and sign-in**<br>
Client-credentials tokens for service-to-service calls, the authorization-code flow with PKCE and a nonce for signing users in, plus refresh, introspection and logout.

</td>
<td width="50%" valign="top">

**🛡️ Validation you can rely on**<br>
`validate()` and `validateIdToken()` run the SDK's own hardened checks — pinned algorithms, exact issuer, audience, expiry, token type — against a DoS-safe key cache, not a library's defaults.

</td>
</tr>
<tr>
<td width="50%" valign="top">

**🧰 The Admin REST API**<br>
Users, clients, realms, roles and groups behind one facade, and `raw()` hands you the underlying typed client for everything the facade does not cover.

</td>
<td width="50%" valign="top">

**🧯 Failures you can catch**<br>
One `KeycloakException` hierarchy. Secrets and tokens are masked in strings, JSON and dumps; TLS verification is on, and the clients the SDK builds have timeouts set.

</td>
</tr>
</table>

This is a client library: the [Keycloak](https://www.keycloak.org/) server is a separate product that your app talks to. It is part of a **nine-language polyglot SDK** (Java · Python · Node · Go · C# · PHP · Rust · Ruby · Kotlin) — one API shape, nine idioms: [github.com/xzawed/KeyCloakSDK](https://github.com/xzawed/KeyCloakSDK).

## How it fits together

<img src="https://raw.githubusercontent.com/xzawed/KeyCloakSDK/main/docs/assets/readme/php/architecture.svg" alt="Layers: your PHP app calls KeycloakClient::create(), which gives auth() — the AuthClient for tokens, sign-in and validation — and admin() — the AdminClient with users, clients, realms, roles, groups and raw(). Underneath are the SDK's OIDC endpoints, JWT validator, JWKS cache and the admin facade's own token; then the wrapped libraries league/oauth2-client with stevenmaguire/oauth2-keycloak, firebase/php-jwt, fschmtt/keycloak-rest-api-client-php and Guzzle; then the Keycloak server." width="100%">

| Piece | What it does |
|---|---|
| `KeycloakClient::create($config)` | The entry point. Assembles `auth()` immediately, with no network call; `admin()` is created lazily on its first call and needs a client secret. `close()` drops the admin facade if one was built |
| `auth()` → `AuthClient` | The token flows, built on `league/oauth2-client` and `stevenmaguire/oauth2-keycloak`. `validate()` and `validateIdToken()` go through the SDK's own `JwtValidator` and `JwksStore` |
| `admin()` → `AdminClient` | Five resources, built on `fschmtt/keycloak-rest-api-client-php`. It owns its token — it does not depend on `auth()`, and you cannot inject a token source |
| `admin()->raw()` | The underlying `Fschmtt\Keycloak\Keycloak` client, for anything the facade does not cover. Errors from it are the library's own |
| Value types | `final readonly class`: `TokenSet`, `ValidatedToken`, `IntrospectionResult`, `AuthorizationRequest` |
| Representations | Admin calls take the library's `Fschmtt\Keycloak\Representation\*` types (`User`, `Client`, `Realm`, `Role`, `Group`); reads return them and lists return the library's collections |

## Requirements

| You need | Notes |
|---|---|
| **PHP 8.3+** | `composer.json` requires `^8.3`. ⚠️ Run a build that includes the PHP2Shell fixes — see below |
| **The `curl` extension** | `composer.json` requires `ext-curl` (`1.5.0` and earlier did not). Without it, Guzzle falls back to PHP's stream wrapper, which reads a response header line of any length |
| **A Keycloak server, 26.6.x** | Verified by the integration suite. No server yet? [Run a throwaway one](https://github.com/xzawed/KeyCloakSDK/blob/main/README.md#2-run-a-keycloak-server) |

> [!WARNING]
> **Run a patched PHP.** Use a PHP build that carries the PHP2Shell fixes (CVE-2026-109618 / CVE-2026-109619) — **8.3.36, 8.4.27, 8.5.12** or later, or your distribution's patched package. The SDK cannot protect an unpatched interpreter, and Composer cannot enforce this for you: distributions backport the fix without changing the version PHP reports, so a minimum PHP version in `composer.json` would also reject patched servers.
>
> **Composer checks extensions when it installs, not at run time** (its default `platform-check` covers only the PHP version). Without `ext-curl`, a bare `composer require xzawed/keycloak-sdk` warns, installs `1.5.0` and still exits 0; a constraint that names `1.5.1` or later is refused, and so is `composer install` from a lock that holds one.

## Install

```bash
composer require "xzawed/keycloak-sdk:^1.0"
```

```php
use Xzawed\Keycloak\{KeycloakClient, KeycloakConfig};   // admin lives under Xzawed\Keycloak\Admin
```

<details>
<summary><b>Why does the package come from a separate repository?</b></summary>

The SDK is developed in the `php/` directory of a polyglot monorepo, and Packagist cannot install from a subdirectory. So each release is subtree-split into the dedicated read-only repository [`xzawed/keycloak-sdk-php`](https://github.com/xzawed/keycloak-sdk-php), and Packagist reads that repository. The package name stays `xzawed/keycloak-sdk`. Issues and pull requests go to [the monorepo](https://github.com/xzawed/KeyCloakSDK/issues).

</details>

### Set up a client in Keycloak

In the admin console, set up the client the SDK authenticates as:

| Set this | Why |
|---|---|
| A **confidential client with its service account enabled** (*Service accounts roles* on) | This client's id and secret are the `clientId` / `clientSecret` the examples take |
| On the client's **Service account roles** tab, the `realm-management` roles `manage-users` and `view-users` | Enabling the service account gets the client a token, not permission — without these roles every Admin call fails with `403` |
| An **Audience** protocol mapper on the client — *or* `expectedAudience:` in the SDK | `validate()` requires the token's `aud` to contain the audience you expect (`clientId` by default), and a realm with default settings does not put the client id into a client-credentials token |

## Quick start

Three steps — **get a token → validate it → call the Admin API**:

<img src="https://raw.githubusercontent.com/xzawed/KeyCloakSDK/main/docs/assets/readme/php/request-flow.svg" alt="Sequence between your PHP service, the SDK and Keycloak. 1, get a token: $client->auth()->clientCredentialsToken() sends a client-credentials token request and returns a TokenSet. 2, validate it: $client->auth()->validate($token->accessToken) fetches the signing keys only when needed, checks the token locally and returns a ValidatedToken or throws TokenValidationError. 3, call the Admin API: $users->create(...) sends an Admin REST call with the admin facade's own token, which the admin library caches and refreshes, and returns nothing." width="100%">

```php
<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Fschmtt\Keycloak\Representation\User;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

$client = KeycloakClient::create(new KeycloakConfig(
    serverUrl: 'https://kc.example.com',
    realm: 'myrealm',
    clientId: 'my-app',
    clientSecret: '…', // load from an env var / secret manager; __toString is auto-masked
));

// 1) client-credentials grant. TokenSet::__toString() masks the tokens (accessToken=***).
$token = $client->auth()->clientCredentialsToken();
echo "token type: {$token->tokenType}, expires in: {$token->expiresIn}s\n";

// 2) hardened verification (alg pinning · exact iss · aud containment · mandatory exp · clock skew).
$validated = $client->auth()->validate($token->accessToken);
echo "subject: {$validated->subject}, issuer: {$validated->issuer}\n";

// 3) admin API — create/update return void (sister-language isomorphism). Look the id up with findIdByUsername().
$users = $client->admin()->users();
$users->create(new User(username: 'alice', enabled: true));
$userId = $users->findIdByUsername('alice');
$users->update($userId, $users->get($userId)->withEmail('alice@example.com'));
echo "created userId={$userId}\n";
```

> [!TIP]
> **If step 2 rejects a token you just received, the audience check is doing its job.** Validation requires the token's `aud` to contain `clientId`. A realm with default settings does *not* put the client id in a client-credentials token's `aud`. On such a realm, either pass `expectedAudience: 'my-api'` (the audience your realm actually issues) or add an *Audience* protocol mapper to the client in Keycloak.

The runnable version is [`examples/quickstart.php`](https://github.com/xzawed/KeyCloakSDK/blob/main/php/examples/quickstart.php).

## Sign users in

The authorization-code flow with PKCE (S256) and a nonce. `createAuthorizationRequest()` builds the login URL and issues the state, the PKCE code verifier and the nonce; your app keeps them in its session and checks the state on the callback.

<img src="https://raw.githubusercontent.com/xzawed/KeyCloakSDK/main/docs/assets/readme/php/login-flow.svg" alt="Sign-in sequence between the browser, your PHP app, the SDK and Keycloak: createAuthorizationRequest($callback) returns the URL, state, PKCE code verifier and nonce, which your app stores in the session; the browser is redirected to Keycloak, the user logs in, and Keycloak redirects back with code and state; your app checks the state, then exchangeCode() swaps the code and verifier for tokens, validates the id_token and compares its nonce, and returns a TokenSet." width="100%">

In a plain PHP app, with `$client` built as in the quick start, you need two routes: one for login and one for the callback. **The login route:**

```php
session_start();
$auth = $client->auth();
$callback = 'https://app.example.com/callback'; // registered as a valid redirect URI in Keycloak

// The SDK issues the state, a PKCE code verifier and a nonce; keep them in the session.
$req = $auth->createAuthorizationRequest($callback);
$_SESSION['kc'] = ['state' => $req->state, 'verifier' => $req->codeVerifier, 'nonce' => $req->nonce];
header('Location: ' . $req->url);
exit;
```

**The callback route** — Keycloak redirects the browser here with `code` and `state`:

```php
session_start();
$auth = $client->auth();
$callback = 'https://app.example.com/callback'; // the same value the login route used

// Check the state yourself (the SDK is stateless), and use it only once.
$kc = $_SESSION['kc'] ?? null;
unset($_SESSION['kc']);
if ($kc === null || !hash_equals($kc['state'], (string) ($_GET['state'] ?? ''))) {
    throw new RuntimeException('OAuth state mismatch');
}
$code = (string) ($_GET['code'] ?? '');
$tokens = $auth->exchangeCode($code, $kc['verifier'], $kc['nonce'], $callback);
```

| Do this | Because |
|---|---|
| **Pass the nonce** as the third argument of `exchangeCode()` | The SDK then runs `validateIdToken()` and compares the nonce claim, which protects against `id_token` replay. If you omit it, that check is skipped, as in seven other languages |
| **Check `state` yourself** | `exchangeCode()` is stateless, so it does not verify the OAuth `state` |
| **Use the same redirect URI** in both calls | OAuth requires the token request's `redirect_uri` to match the one used for authorization. If neither the call nor `KeycloakConfig`'s `redirectUri:` gives one, `createAuthorizationRequest()` throws `KeycloakConfigError` |
| **Validate an `id_token` you already hold** with `$auth->validateIdToken($idToken)` | It runs the same check as `exchangeCode()`, with this client's JWKS cache, but it does not compare a nonce |

## Auth API

`$client->auth()` returns the `AuthClient`. Each method returns a value or throws a `KeycloakException` subclass:

| Method | Returns | What it does |
|---|---|---|
| `clientCredentialsToken()` | `TokenSet` | A token for this client itself, for service-to-service calls (client-credentials grant) |
| `createAuthorizationRequest($redirectUri = null)` | `AuthorizationRequest` | The login URL, plus the `state`, PKCE `codeVerifier` and `nonce` your app keeps in the session |
| `exchangeCode($code, $codeVerifier, $expectedNonce = null, $redirectUri = null)` | `TokenSet` | Swaps the callback's code for tokens; if you pass the nonce, it also checks the `id_token` |
| `refresh($refreshToken)` | `TokenSet` | A new token set from a refresh token |
| `validate($accessToken)` | `ValidatedToken` | The SDK's hardened local check of an access token — see [Security defaults](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#security-defaults) |
| `validateIdToken($idToken)` | `ValidatedToken` | The same check for an `id_token`: `typ` `ID`, `aud` containing `clientId`, `azp` |
| `introspect($token)` | `IntrospectionResult` | Asks Keycloak whether a token is still active (RFC 7662) |
| `logoutUrl(TokenSet $tokens)` | `string` | Keycloak's end-session URL for these tokens; redirect the browser there |
| `logout($refreshToken)` | `void` | Ends the session at Keycloak from the server side; succeeds on HTTP 204 only |

## Admin API

Five resources, five operations each. Methods take the library's representation types (`Fschmtt\Keycloak\Representation\*`). `get` and `import` return a representation, the list methods return the library's collections (`Fschmtt\Keycloak\Collection\*`), and `create`, `update` and `delete` return `void`:

| Resource | Create | Read | List | Update | Delete |
|---|---|---|---|---|---|
| `users()` | `create(User)` | `get($id)` | `search(?Criteria)` | `update($id, User)` | `delete($id)` |
| `clients()` | `import(Client)` | `get($uuid)` | `all(?Criteria)` | `update($uuid, Client)` | `delete($uuid)` |
| `realms()` | `import(Realm)` | `get($realm)` | `all(?Criteria)` | `update($realm, Realm)` | `delete($realm)` |
| `roles()` | `create(Role)` | `get($name)` | `all()` | `update($name, Role)` | `delete($name)` |
| `groups()` | `create(Group)` | `get($id)` | `all()` | `update($id, Group)` | `delete($id)` |

- **`create` and `update` return `void`**, as in the other language SDKs. To find a new user's id, call `users()->findIdByUsername()`. Clients and realms are created with `import()`, which returns the stored representation.
- **`users()->search()` matches `username` as a substring** unless the criteria set `exact`. `users()->findByUsername($username)` returns the one user with exactly that username, or `null`. If Keycloak returns two, it throws `KeycloakConflictError` (409) instead of picking one.
- **`roles()->update()` takes the current name first** — `update('reporting', new Role(name: 'analytics'))` renames a role.
- **Each id or name is sent as a single path segment.** `get`, `update` and `delete` refuse `.` and `..` before any request (`KeycloakTransportError`). For any other value, they percent-encode every byte outside the RFC 3986 unreserved set.
- **Need something else?** `admin()->raw()` returns the underlying `Fschmtt\Keycloak\Keycloak` client. The [Admin capability matrix](https://github.com/xzawed/KeyCloakSDK/blob/main/docs/reference/admin-capability.md#admin-capability-matrix) shows what each language's facade covers.

## Configuration

`KeycloakConfig` takes named arguments:

| Argument | Default | What it does |
|---|---|---|
| `serverUrl` | required | Absolute `http` or `https` URL with a host. No userinfo, query, fragment, space, or control character, and no empty or out-of-range port — `KeycloakConfigError`, and the message does not quote the URL (`serverUrl must be an absolute http(s) URL: …`). Trailing slashes are stripped. The stored value is the form Keycloak writes in `iss`: scheme lowercased, host unchanged, a path kept as written, port without leading zeros, and omitted when it is the scheme's default (`80` for `http`, `443` for `https`) |
| `realm` | required | Exactly `.` or `..` throws `KeycloakConfigError` (`realm cannot be "." or ".."`). Any other name becomes the issuer segment as UTF-8: `A-Za-z0-9-._~'` stay as written, every other byte is an uppercase `%XX`, and a name that is already percent-encoded is encoded again |
| `clientId` | required | The client the SDK acts as |
| `clientSecret` | `null` | Needed for client credentials and for `admin()`, unless `clientAuthentication` is set. Sent in the body of the token grants, the token provider and logout, and as HTTP Basic on introspection. With none (`null` or `''`), those requests send `client_id` as a form field and no `client_secret` and no `Authorization` header. Masked in `__toString()`, `json_encode()` and dumps |
| `clientAuthentication` | `null` | `ClientAuthentication::tlsClientAuth()` — the client authenticates by its TLS client certificate (RFC 8705 `tls_client_auth`, Keycloak's *X509 Certificate* client authenticator): every request sends `client_id` as a form field with no secret and no `Authorization` header, and `admin()` needs no `clientSecret`. Setting a `clientSecret` with it throws `KeycloakConfigError` (`clientSecret must not be set when client authentication is tls_client_auth`). The certificate is `tlsClientCert`, or one a service mesh or proxy presents. Or `ClientAuthentication::privateKeyJwt(...)` — a signed JWT instead of a secret ([below](#authenticate-with-a-signed-jwt)). Read it back with `clientAuthentication()` |
| `scopes` | `['openid']` | The scopes of the authorization request |
| `connectTimeout` · `readTimeout` | `5` and `10` seconds | Finite and greater than `0`, or `KeycloakConfigError`. `KeycloakClient::create()` and the admin facade set both on the Guzzle clients they build. A client you pass to `AuthClient`, or into an admin resource with `withHttpClient`, keeps its own timeouts |
| `redirectUri` | `null` | The callback URL `createAuthorizationRequest()` sends when the call passes none. Validated when the config is built |
| `signatureAlgorithms` | `['RS256']` | The JWT signature algorithms that validation accepts — set e.g. `ES256` if your realm signs with it. Each name must be one the validator verifies with a public JWK, exactly cased (`JwtValidator::verifiableSignatureAlgorithms()`: `RS256` `RS384` `RS512` `ES256` `ES384` `ES256K`, plus `EdDSA` with ext-sodium and `PS256` with `phpseclib/phpseclib` installed); anything else — `rs256`, `none`, any `HS*` (a JWKS holds public keys only) or a typo — throws `KeycloakConfigError` (`unsupported signature algorithm: <name>`) |
| `clockSkew` | `30` | Seconds of clock skew allowed on time claims; a negative value throws `KeycloakConfigError` |
| `jwksMinRefetchSeconds` | `30` | Minimum seconds between JWKS refetches caused by an unknown key id |
| `expectedAudience` | `null` (= `clientId`) | The value an access token's `aud` must contain. An `id_token` is always checked against `clientId` |
| `adminServerVersion` | `'26.6.0'` | The Keycloak version (`x.y.z`) the admin facade tells its underlying client, so it never calls `GET /admin/serverinfo` — which Keycloak 26.4+ answers without the version for an account lacking `manage-realm` |

Issuer, token, authorization, introspection, end-session and JWKS URLs are assembled from the stored `serverUrl` and that realm segment; the admin API's base URL is the stored `serverUrl`. `.well-known/openid-configuration` is not fetched, so a discovery document cannot rename an endpoint.

### Authenticate with a signed JWT

For a client whose Keycloak *Client Authenticator* is **Signed JWT** (`private_key_jwt`), pass its private key instead of a secret:

```php
use Xzawed\Keycloak\ClientAuthentication;

$config = new KeycloakConfig(
    serverUrl: 'https://keycloak.example.com',
    realm: 'my-realm',
    clientId: 'my-service',
    clientAuthentication: ClientAuthentication::privateKeyJwt(
        file_get_contents('/run/secrets/client-key.pem'),   // unencrypted PKCS#8 PEM
        'RS256',                                             // the client's "Signature algorithm"
        null,                                                // or the key id Keycloak has for the key
    ),
);
```

- **Every request that identifies the client** — the three token grants, introspection, logout, `ClientCredentialsTokenProvider` and the admin facade's own grant — sends `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and a `client_assertion` signed for that request alone. No `client_secret` and no `Authorization` header; `admin()` needs no `clientSecret`.
- **The assertion**: header `alg` (and `kid` when you pass a key id); claims exactly `iss` = `sub` = `clientId`, `aud` = the realm issuer (`{frontendUrl or serverUrl}/realms/{realm}` — the issuer tokens are validated against), a random `jti`, `iat` = now, `exp` = `iat` + 60 seconds. Keycloak refuses an `iat` more than about 15 seconds in its future, so keep the clocks in sync.
- **Algorithms**: `RS256` (default), `RS384`, `RS512`, `PS256`, `PS384`, `PS512` with an RSA key of at least 2048 bits; `ES256` or `ES384` with an EC key on P-256 or P-384 (no `ES512`). Only ext-openssl is used.
- **The key is checked once, when the value is built**, and a failure throws `KeycloakConfigError` with a message that quotes no part of the key — in this order: an unsupported algorithm (`private_key_jwt algorithm must be one of …`), an input that is not — once surrounding whitespace is trimmed — exactly one unencrypted PKCS#8 `PRIVATE KEY` block and nothing else (`private_key_jwt key must be an unencrypted PKCS#8 PEM private key (convert with: openssl pkcs8 -topk8 -nocrypt)` — PKCS#1 `RSA PRIVATE KEY`, SEC1 `EC PRIVATE KEY` and encrypted keys included), a key of the wrong type or curve, Ed25519 and other families included (`private_key_jwt key does not match algorithm <ALG>`), an RSA key under 2048 bits (`private_key_jwt RSA key must be at least 2048 bits`), an empty key id (`private_key_jwt keyId must not be empty`). A `clientSecret` alongside it throws `clientSecret must not be set when client authentication is private_key_jwt`.
- **The PEM is not kept** — only the parsed key. `__toString()`, `json_encode()` and dumps show `private_key_jwt` (and, for the value itself, the algorithm and key id), never the key; `serialize()` throws. A signing failure at request time, which validation rules out, is a `KeycloakAuthError` (`private_key_jwt client assertion could not be signed`) with no cause.

### Share the JWKS across PHP-FPM requests

Under PHP-FPM every request builds a new client, so by default the first validation of every request fetches the JWKS. Pass any PSR-16 cache (`psr/simple-cache` 1, 2 or 3) as the second argument and the key set is shared instead:

```php
$client = KeycloakClient::create($config, $psr16Cache);
```

Only the JWKS document (public keys) goes in the cache, with the time it was fetched; tokens never do. The 300-second key-set lifetime still counts from that fetch, whichever process made it, so a key removed from the realm stops passing within 300 seconds, as without a cache. A cached document is checked like a fetched one, a key ID it does not hold still triggers a rate-limited fetch, and a cache that fails or holds something unusable or stale just means a fetch.

> [!WARNING]
> **The cache is a trust boundary.** Anyone who can write that cache entry can plant signing keys, and the SDK will then accept tokens signed with them. Use a cache only your application writes — not one shared with other tenants or services.

## Security defaults

<img src="https://raw.githubusercontent.com/xzawed/KeyCloakSDK/main/docs/assets/readme/php/security.svg" alt="What validate() does to a token, in order: refuse an oversized token, refuse one without exactly two dots, gate the header algorithm against the pinned list, look the key up in the JWKS cache — keys expire, refetches are rate-limited and failures back off — verify the signature, then check the claims: exact iss, aud containment, exp required, bounded clock skew, typ Bearer or DPoP. Only then does it return a ValidatedToken. Alongside: secrets are masked, TLS verification is on, the clients the SDK builds have timeouts set, redirects are not followed, response bodies are size-capped, and an expired key set is never used." width="100%">

| Default | In short |
|---|---|
| **Algorithm pinning** | Only the configured algorithms are accepted; the token header's `alg`, including `none`, is never trusted |
| **Hardened claims** | Exact `iss`, `aud` containment, mandatory `exp`, bounded clock skew, and only access-token `typ` values for `validate()` |
| **id_token checks** | `validateIdToken()` and a nonce-checked `exchangeCode()` require `typ` `ID`, `aud` containing `clientId` and a matching `azp` |
| **Bounded token input** | An oversized or malformed token is refused before the SDK splits it, decodes it or makes a JWKS request |
| **DoS-safe JWKS** | Keys expire, refetches are rate-limited, failures back off and fail fast — forged key ids cannot make the SDK flood the IdP with requests |
| **Replay protection** | Every authorization request carries a nonce, and `exchangeCode()` checks it when you pass it back |
| **Secret handling** | Secrets, tokens and the PKCE verifier are masked; TLS verification is on; the clients the SDK builds have connect and read timeouts set |
| **No redirects** | The HTTP clients the SDK builds do not follow redirects, so a 307/308 cannot resend a secret to another origin |

<details>
<summary><b>The details — what each default does, exactly</b></summary>

- **Algorithm pinning** — the accepted JWT signature algorithms are pinned (`RS256` by default, configurable via `signatureAlgorithms:`); the header-supplied `alg`, including `none`, is never trusted, and an `HS*` algorithm is refused even when listed (a JWKS holds public keys only, so an HMAC secret could only be public material). The SDK decodes the raw header segment itself so it can check `alg` *before* verification: `firebase/php-jwt` fills its `&$headers` out-parameter only inside `decode`, which already takes the key.
- **Hardened claims** — exact `iss` match, `aud` containment check, mandatory `exp` (a token without one is rejected), a bounded clock skew (`clockSkew:`, default 30s). `validate()` also refuses a token whose payload `typ` is not `Bearer` or `DPoP` (compared case-insensitively, as Keycloak does), such as an id, refresh, offline or logout token.
- **id_token** — `auth()->validateIdToken($idToken)` checks an id_token you already hold, using this client's `clientId` and `validate()`'s JWKS cache (not a second `JwtValidator`). It is the same check that `exchangeCode()` runs, when given a nonce, before it compares `nonce`: `aud` must contain `clientId` (not `expectedAudience`), payload `typ` must be exactly `ID`, and `azp` must be `clientId` when present and is required when `aud` has several values. It does not compare `nonce`. Failure is `TokenValidationError`; `exchangeCode()` wraps that in `KeycloakAuthError`.
- **Bounded token input** — `validate()` and `validateIdToken()` reject a token longer than `JwtValidator::JWT_MAX_BYTES` with `TokenValidationError` before splitting or decoding it (and without a JWKS request), and a token without exactly two dots before splitting it. Verification has to decode the header and payload before it can check the signature. Without that bound, an attacker-chosen token made the validator allocate up to about 167 bytes per input byte, and a 768 KiB token ended the request with a fatal out-of-memory error under PHP's default `memory_limit`. PHP2Shell (see [Requirements](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#requirements)) can turn that kind of attacker-reachable fatal error into code execution on an unpatched runtime.
- **DoS-safe JWKS** — a fetched key set is used for 300 seconds. The first validation after that fetches it again, and if that fetch fails the validation fails (`KeycloakTransportError`): keys older than 300 seconds are never used, even during an IdP outage. Within those 300 seconds, only an unknown key ID (key rotation) triggers a refetch — a bad signature never does — and refetches are rate-limited by `jwksMinRefetchSeconds:` (default 30s). So, **once the key set has been fetched**, no number of forged random `kid`s can make the SDK send more than one JWKS request per interval on top of that 300-second refetch. A *failed* fetch is bounded separately: consecutive failures back off exponentially (0.2s, doubling, capped at 5s, with jitter), and inside that window the SDK **fails fast without contacting the IdP**. So a cold cache during an IdP outage no longer turns every validation into a request (measured: 20 attempts → 1 request, down from 20). ⚠️ The SDK never sleeps — it returns the error immediately, so you decide how to pace retries. ⚠️ Like the refetch rate limit itself, this state is per-instance: under classic PHP-FPM a fresh store is built per request, so the bound holds within one request.
- **OIDC nonce / `id_token` replay protection** — `createAuthorizationRequest()` always issues a cryptographic nonce, puts it on the authorization URL, and returns it in `AuthorizationRequest::$nonce`. Pass that value as the optional third argument to `exchangeCode()`, and the SDK runs `validateIdToken()` (above) before comparing the nonce claim. If you omit the nonce, that check is skipped, as in seven other languages; the Node SDK instead fails the exchange when the id_token carries a nonce.
- **Secret handling** — `KeycloakConfig`, `TokenSet` and `AuthorizationRequest` mask secrets, tokens and the PKCE verifier fully (`***`, no prefix) in both `__toString()` and `json_encode()` (all three implement `JsonSerializable`). TLS verification is on by default. `KeycloakClient::create()` and the admin facade set both connect and read timeouts on the clients they build. A Guzzle client you pass in is used as-is, so its own timeouts apply.
- **No redirects** — the Guzzle clients the SDK builds through `KeycloakClient::create()` do not follow redirects (`allow_redirects` is off). A Guzzle client you pass to the `AuthClient` constructor is used as-is. So is the HTTP client inside a fschmtt `Keycloak` that you build and pass to an admin resource constructor; Guzzle's default follows up to 5. With such a client, a 307 or 308 to another origin re-sends the request body — the `client_secret` of the token grants and logout (with the code and PKCE verifier or the refresh token), the introspected token, or, through `UsersResource`, the user representation. Build the client with `['allow_redirects' => false]`.

</details>

> [!NOTE]
> **Two scope limits worth knowing.** The JWKS cache and its rate limit are per-`JwksStore` in-memory state, so how far they reach depends on how you deploy: under a long-running worker (Swoole, RoadRunner) they span requests, but under classic PHP-FPM every request builds a fresh store and the limit applies only within that one request (a [PSR-16 cache](#share-the-jwks-across-php-fpm-requests) shares the key set, not the limit). Second, masking covers this SDK's own `__toString()` and `json_encode()`, plus the engine dumps that honour `__debugInfo()` — `var_dump()`, `print_r()` and `debug_zval_dump()`. It does **not** cover `var_export()`, which reads the properties directly and prints the raw value. PHP also has no erasable string type, so the client secret lives in an ordinary `string` for its lifetime: masking is defence in depth, not a guarantee about your logs. Reporting and supported versions: [SECURITY.md](https://github.com/xzawed/KeyCloakSDK/blob/main/SECURITY.md).

## Errors

Everything the SDK throws is a `KeycloakException` (namespace `Xzawed\Keycloak\Exception`), so one `catch` covers them all — and the subclasses tell you what went wrong:

<img src="https://raw.githubusercontent.com/xzawed/KeyCloakSDK/main/docs/assets/readme/php/errors.svg" alt="Exception hierarchy: RuntimeException, then KeycloakException, then KeycloakConfigError, KeycloakAuthError with oauthError, TokenValidationError, KeycloakTransportError and KeycloakAdminError with getStatusCode(); under KeycloakAdminError are KeycloakNotFoundError for 404, KeycloakConflictError for 409 and KeycloakForbiddenError for 403. Beside it, a code example catches KeycloakNotFoundError and KeycloakAuthError around a delete, and a note says getPrevious() is a SanitizedCause when a lower library failed." width="100%">

| Exception | Thrown when |
|---|---|
| `KeycloakConfigError` | The configuration or a redirect URI is invalid — caught before any request |
| `KeycloakAuthError` | Keycloak refused a token, introspection or logout request, or answered with something unusable — including the admin facade's own token request. `oauthError` holds a code-shaped OAuth `error`, or `null` |
| `TokenValidationError` | `validate()` or `validateIdToken()` rejected the token |
| `KeycloakTransportError` | The request did not complete — network or TLS failure, timeout, a body over a size cap or one that stalls — or the SDK refused to send it |
| `KeycloakAdminError` | An admin call failed; `getStatusCode()` carries the HTTP status when there is one. `KeycloakNotFoundError` (404), `KeycloakConflictError` (409) and `KeycloakForbiddenError` (403) narrow it down |

```php
try {
    $client->admin()->users()->delete($userId);
} catch (KeycloakNotFoundError) {
    // already gone
} catch (KeycloakAuthError $e) {
    // the admin facade could not get its token — wrong client secret, or the service account is disabled
}
```

When an exception from a wrapped library caused the failure, `getPrevious()` is a `SanitizedCause`: it keeps the original class name (`originalClass`), code, file, line and a trace without arguments, so a secret in that exception never reaches your logs. An SDK exception that wraps another SDK exception keeps it as is: for example, a nonce-checked `exchangeCode()` wraps the `TokenValidationError` of a bad `id_token`. `getPrevious()` is `null` when nothing failed underneath. Missing service-account roles do not make the token request fail: the admin call itself gets `403`, which is `KeycloakForbiddenError`. `admin()->raw()` is the escape hatch to the underlying typed client — failures there are the library's own.

## Upgrading from `1.0.0`

**No public API was removed or changed incompatibly since `1.0.0`.** On every build, CI compares the API with the previous release (see [Versioning and support](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#versioning-and-support)). What changed is **behaviour**, which that comparison cannot see. Below are the changes since `1.1.0` that code written against `1.0.0` can notice without being edited, collected from the release notes and the source diff between the tags (the [changelog](https://github.com/xzawed/KeyCloakSDK/blob/main/CHANGELOG.md) has the measurements). Each item names the release that brought it — *after `1.7.0`* means not released yet — so on a later `1.x` you can skip the ones at or below your version.

<details>
<summary><b>Return values</b></summary>

- `TokenSet::isExpired()` returns `true` when the token response had no `expires_in` (`1.1.0`; it returned `false`). `ClientCredentialsTokenProvider` therefore fetches a new token instead of reusing one whose lifetime is unknown.

</details>

<details>
<summary><b>Exception classes</b></summary>

- The token grants of `AuthClient` (`clientCredentialsToken`, `refresh`, `exchangeCode`) throw `KeycloakAuthError`, not `KeycloakTransportError`, for a response that is not JSON or a JSON object whose `access_token` is missing or empty (`1.5.2`). Any other non-string `access_token` has thrown `KeycloakAuthError` since `1.2.0`; before that it leaked a `\TypeError`.
- An exception from outside the PSR-18 contract becomes `KeycloakTransportError` — `token request failed unexpectedly` in `ClientCredentialsTokenProvider` and `JWKS fetch failed unexpectedly` in `JwksStore` (`1.2.0`). A JWKS body that cannot be read is `KeycloakTransportError('JWKS response could not be read')` rather than the underlying `\RuntimeException` (`1.4.1`).
- `getPrevious()` on an SDK exception is a `SanitizedCause` instead of the original exception (auth `1.2.0`, admin `1.3.0`). It keeps the original class name (`originalClass`), code, file, line and a trace without arguments. Code that reached the Guzzle or league exception through `getPrevious()` no longer can.
- `exchangeCode()` with a nonce reports an invalid `id_token` as `KeycloakAuthError` (`authorization code exchange failed: invalid id_token: …`) whose `getPrevious()` is the `TokenValidationError` — as it did in `1.0.0`, and also for the over-long token that `1.5.0` refuses. The `1.5.0` release notes said `TokenValidationError`; that was wrong.
- `admin()->raw()`: a failure before the server version is detected surfaces as the admin library's `VersionDetectionException` (`1.4.1`).
- A failed admin token request — an HTTP error of any status, a `3xx` (redirects are not followed), or a 2xx that is not a usable token response (not JSON, invalid UTF-8, no string `access_token`, an access or refresh token that cannot be read as a JWT) — throws `KeycloakAuthError`, not `KeycloakAdminError` or one of its subclasses (`1.6.0`). The status stays in the message and a code-shaped OAuth `error` in `oauthError`. A token-endpoint `404` used to be `KeycloakNotFoundError`, so a `delete()` whose token request failed looked as if the resource was already gone, without any admin request; a `403` and a `409` likewise became `KeycloakForbiddenError` and `KeycloakConflictError`. A `302` that carried a token used to be accepted. Catch `KeycloakAuthError` around admin calls too.
- An admin write (`create`, `import` or `update` on any of the five resources) whose representation cannot be encoded as JSON (invalid UTF-8, `NAN`, `INF`) throws `KeycloakTransportError` (`admin request failed: the request body could not be encoded as JSON`) without sending any request (`1.6.0`). It used to send the token and server-info requests first and then fail with a `KeycloakAdminError` without status (`admin request failed unexpectedly`). The check runs before the server version is known, so it also refuses an unencodable value in a field that version would have dropped. If your code caught this case only as `KeycloakAdminError`, catch `KeycloakTransportError` too.

</details>

<details>
<summary><b>Exception messages and <code>oauthError</code></b></summary>

- An auth error quotes only a code-shaped OAuth `error`, and `oauthError` holds only such a code (`1.2.0`). A code followed by one newline, such as `"invalid_client\n"`, no longer counts as one, so `oauthError` is `null` (`1.4.0`).
- An admin error says `admin request failed: HTTP <status>` without the response body; a failed admin token request says `admin token request failed: HTTP <status>`, followed by ` (<code>)` when the body carries a code-shaped OAuth `error`; and a failure nothing else classifies says `admin request failed unexpectedly` (`1.3.0`).
- A cause message that would quote a header value is replaced with `(message withheld: it quotes a header value)` (`1.4.0`).
- JSON without `access_token` says `token response has no usable access_token` instead of `token request failed` (`1.5.2`).

</details>

<details>
<summary><b>Inputs that are now refused</b></summary>

- `KeycloakConfig`: a connect or read timeout that is `<= 0` or not finite, and a negative `clockSkew`, throw `KeycloakConfigError` (`1.1.0`). `0` used to mean no timeout at all.
- `TokenSet::fromArray()` and `ClientCredentialsTokenProvider` refuse a token response whose `access_token` is empty or not a string with `KeycloakAuthError`, and `new TokenSet(accessToken: '')` throws (`1.1.0`). The provider already refused a missing one.
- The admin lane refuses an access token that is not an RFC 6750 `b64token` — with `KeycloakAdminError` (no status) in `1.5.1` and `1.5.2`, with `KeycloakAuthError` from `1.6.0`. The standalone `ClientCredentialsTokenProvider` strips leading and trailing SP, HTAB, CR and LF (no other whitespace) and otherwise throws `KeycloakAuthError` (`1.5.1`).
- `IntrospectionResult::fromArray()`, and so `introspect()`, refuse a response whose `active` is missing or not a JSON boolean with `KeycloakAuthError` (RFC 7662 §2.2, `1.6.0`). A missing `active` used to read as inactive, and anything else was cast — the string `"false"` and the number `1` read as **active**. Do not treat the exception as "allow".
- `validate()` and `validateIdToken()` refuse a token longer than `JwtValidator::JWT_MAX_BYTES` (256,000 bytes) with `TokenValidationError`, before splitting or decoding it (`1.5.0`).
- The nonce path of `exchangeCode()` checks the `id_token`'s `aud` against `clientId` rather than `expectedAudience` (`1.3.0`).
- `validate()` accepts only a payload `typ` of `Bearer` or `DPoP`, ignoring ASCII case — Keycloak's own allow-list — and refuses a token whose `typ` is missing or names another Keycloak kind (`ID`, `Refresh`, `Offline`, `Logout`, `Serialized-ID`) with `TokenValidationError` (`1.6.0`). Code that checked an `id_token` with `validate()` now fails; use `validateIdToken()`. A test token built without `typ` fails too.
- The `id_token` path (`exchangeCode()` with a nonce, `validateIdToken()`) accepts only a payload `typ` of exactly `ID`; `azp` is required when `aud` has several values and must be `clientId` when present (`1.6.0`).
- The admin facade's `get`, `update` and `delete` refuse an id or name that is `.` or `..` with `KeycloakTransportError` (`admin request failed: a path segment cannot be "." or ".."`) before any request, and send every other value as one path segment with each byte outside RFC 3986 unreserved written as `%XX` (`1.6.0`). `..` used to be folded by the HTTP client — `users()->delete('..')` sent `DELETE /admin/realms/<realm>/`, which deletes the realm on Keycloak 26.6 — and `/`, `?` and `#` went out raw. `update` on clients and realms now sends only the PUT request.
- `createAuthorizationRequest()` — and `KeycloakConfig`'s `redirectUri:`, when the config is built — refuse a redirect URI that RFC 6749 §3.1.2 forbids (not absolute: `cb`, `/cb`, `//app/cb`, an empty string; or carrying a fragment, even an empty `#`) and one Keycloak's `URI.create` never accepts (whitespace, control characters, any of `` "<>\^`{|} ``, a broken `%`, invalid UTF-8, nothing after the scheme or after `//`, brackets outside the host, a bracketed host that is not an IPv6 address or whose port is above 2147483647, a zone id not written as `%25`) with `KeycloakConfigError` (`1.6.0`). The value is never rewritten. A relative `redirect_uri` that Keycloak used to resolve against the root URL now fails in the SDK.
- `createAuthorizationRequest()` refuses when neither the call nor the config gives a redirect URI (`1.6.0`); an empty `redirect_uri=` used to go out.

</details>

<details>
<summary><b>Responses that no longer count as success</b></summary>

- Token and introspection responses succeed on HTTP **200** only (`1.6.0`); a 201–299 now fails like a 400 with the same body.
- `logout()` succeeds on HTTP **204** only (`1.6.0`) — the only answer Keycloak gives. Every other 2xx and 3xx used to count as success, so an intercepted 200 login page reported the session as ended. Any other status throws `KeycloakAuthError` (`logout failed (HTTP <status>)`). Behind a proxy that turns 204 into 200, fix the proxy.
- A 200 token response (the grants, `ClientCredentialsTokenProvider`, the admin facade's own token) or introspection response that carries an `error` fails as the same `error` would on a 400, and the rest of the body is not used (`1.6.0`) — the `access_token` that came with it used to be returned, cached and sent to the admin API, and `active: true` read as active. That holds for a non-string `error` too (a number, object, array or boolean, `0` and `false` included); only `null` and `""` count as no error.
- `1.6.0` also tightens what counts as a usable token, introspection or admin response — the `Content-Type`, a JSON member named twice, an oversized `id_token`, a 3xx answer, a read whose top-level JSON is not the shape it asked for. The **Fixed** entries of the [changelog](https://github.com/xzawed/KeyCloakSDK/blob/main/CHANGELOG.md) list each one.

</details>

<details>
<summary><b>Limits on what the SDK reads</b> — each is a <code>KeycloakTransportError</code></summary>

- A JWKS body over 51,200 bytes at any status, and a key set with no keys; the cached set is kept (`1.1.0`).
- A token, introspection, logout or admin-token response body over 1,048,576 bytes (`1.4.0`). Through `raw()` it is Guzzle's `RequestException`.
- A JWKS, token, introspection or logout body that stalls before its end (`1.4.1`).

Admin writes (`create`, `update`, `delete`, and `import` for clients and realms) no longer receive their 2xx body, so a write whose 2xx body is cut off now succeeds. An error body (3xx or above) is received only up to 1,048,576 bytes, and the SDK does not wait for one that stalls after that. A GET that used to read a 3xx body longer than that as success now throws `KeycloakAdminError` (no status) when the cut JSON cannot be parsed; through `raw()` it is the serializer's `NotEncodableValueException` (`1.5.0`). From `1.6.0` the facade does not read a 3xx at all: any 3xx is `KeycloakAdminError` carrying that status.

</details>

<details>
<summary><b>Timing</b></summary>

- Consecutive JWKS fetch failures back off exponentially, and inside that window the SDK fails fast without contacting the IdP (`1.1.0`). The jitter is drawn once per failure (`1.5.1`).
- A key set is used for 300 seconds; after that, a failed refetch fails the validation instead of falling back to the old keys (`1.5.1`).

</details>

<details>
<summary><b>What gets printed</b></summary>

- `json_encode()` of `TokenSet`, `KeycloakConfig` and `AuthorizationRequest` masks the tokens, the client secret and the PKCE verifier as `***`, including a `null` token. `AuthorizationRequest` gained `__toString()` (`1.1.0`).
- `var_dump()` and `print_r()` of the client and the auth and admin facades no longer print the client secret or an in-flight PKCE verifier, and `JwtValidator` no longer leaves the start of a token in stack traces (`1.1.0`).
- `#[\SensitiveParameter]` hides the secret-carrying arguments of `AuthClient` (`1.1.0`) and of the admin resources (`1.3.0`) in stack traces.

</details>

<details>
<summary><b>Inputs that are now accepted</b></summary>

- A numeric `refresh_token` and a fractional `expires_in` are accepted (`1.2.0`; they raised `\TypeError`).

</details>

<details>
<summary><b>Requirements</b></summary>

- `ext-curl` is required, and the floors are `guzzlehttp/guzzle` `^7.15.2` and `guzzlehttp/psr7` `^2.12.3` (`1.5.1`). Without curl, Composer stays on `1.5.0` — see [Requirements](https://github.com/xzawed/KeyCloakSDK/blob/main/php/README.md#requirements).
- The admin library pin moved from `fschmtt/keycloak-rest-api-client-php` `0.42.0` to `0.43.0` (`1.4.0`) and `0.44.0` (`1.4.1`). `admin()->raw()` returns that library's client, so read its changelog if you call it.

</details>

**Additions** — nothing to do: an optional `$redirectUri` on `createAuthorizationRequest()` and `exchangeCode()` (`1.1.0`), `JwtValidator::validateIdToken()` (`1.3.0`), `AuthClient::validateIdToken()` (`1.6.0`), `SanitizedCause::of()` and `SanitizedCause::$originalClass` (`1.2.0`), and the public constants `JwksStore::JWKS_MAX_BYTES` and `JwksStore::JWKS_READ_CHUNK_BYTES` (`1.1.0`), `ErrorTranslation::TOKEN_PATH` (`1.4.0`) and `JwtValidator::JWT_MAX_BYTES` (`1.5.0`).

## Upgrading from `0.1.0`

**One signature changed, and it is a fix rather than a rearrangement.**

`roles()->update(Role $role)` became **`roles()->update(string $name, Role $role)`**. The old form took only the representation, and the wrapped library builds the request path out of `$role->getName()` — so the path and the body came from the same value and **a rename could not be expressed**. Measured on `0.1.0`: asking to rename `old-name` to `new-name` sent `PUT /roles/new-name` with body `{"name":"new-name"}`, and the current name appeared nowhere in the request. Keycloak renames with `PUT /{current name}` carrying the new name in the body, so that request was not a rename — it was an update aimed at a role that does not exist yet.

```php
// before — the one-argument form could only update a role in place
$admin->roles()->update(new Role(name: 'reporting'));

// now — address by the current name, put the new one in the body
$admin->roles()->update('reporting', new Role(name: 'analytics'));

// updating without renaming: repeat the name
$admin->roles()->update('reporting', new Role(name: 'reporting', description: 'Read-only'));
```

The other eight language SDKs always took `(name, representation)`; this brings PHP back in line with them. Nothing else changed — `users()`, `clients()`, `realms()` and `groups()` already took a separate identifier and are untouched.

## Upgrading from `0.1.0-rc.1`

`0.1.0-rc.2` adds OIDC `nonce` so `id_token` replay can be detected, which changes two signatures. **One of them can break your code:**

1. **`new AuthorizationRequest(...)` gains a required `string $nonce`.** If you construct this type by hand, you get a `TypeError` for the missing argument. Let the SDK build it instead — `$client->auth()->createAuthorizationRequest(...)` returns a fully populated instance. Reading fields off the returned object is unaffected (a field was *added*, none removed).
2. **`exchangeCode()` gains an optional third argument.** Two-argument calls keep working unchanged — but that path still does **not** verify the `id_token`. To get replay protection, pass the nonce you were given: `exchangeCode($code, $verifier, $req->nonce)`.

## Versioning and support

| Promise | What it means |
|---|---|
| **SemVer, machine-backed** | This SDK is **`1.0`**: a breaking change to the public API requires a **major** bump. On every build, CI compares this SDK's public API with the **previously published artifact** (`php-semver-checker`, judged by the body of its report), and a removal or an incompatible change fails the build |
| **Surface, not behaviour** | ⚠️ **The CI check compares the API _surface_.** It does not catch a change that keeps the surface identical but alters behaviour, so read the release notes before upgrading |
| **Newest release only** | Only the newest released version of each language SDK receives security fixes; there are no long-term-support lines, and fixes are not backported to older releases |
| **Independent numbers** | **Each of the nine language SDKs is versioned independently.** All nine reached `1.0.0` in the same release wave because they earned the same guarantee at the same time — they do **not** move in lockstep afterwards |

To move up within `1.x`: `composer update xzawed/keycloak-sdk`, after reading the [CHANGELOG](https://github.com/xzawed/KeyCloakSDK/blob/main/CHANGELOG.md).

## Documentation

| Document | What you'll find |
|---|---|
| 🧭 **[Project overview](https://github.com/xzawed/KeyCloakSDK)** | all nine languages, what is identical and what is not |
| 📜 **[Changelog](https://github.com/xzawed/KeyCloakSDK/blob/main/CHANGELOG.md)** | **read this before upgrading**; breaking changes are listed per language |
| 🚀 **[Getting started](https://github.com/xzawed/KeyCloakSDK/blob/main/docs/guides/getting-started.md#php)** | install and quickstart for this language |
| 🧩 **[Compatibility](https://github.com/xzawed/KeyCloakSDK/blob/main/docs/reference/compatibility.md)** | which Keycloak server range and wrapped libraries each published version shipped against |
| 💻 **[Full PHP example](https://github.com/xzawed/KeyCloakSDK/blob/main/php/examples/quickstart.php)** | the quick start, runnable |
| 🖥️ **[Deploying a Keycloak server](https://github.com/xzawed/KeyCloakSDK/blob/main/docs/guides/deploying-keycloak-server.md)** | the server your app connects to |
| 🔒 **[Security policy](https://github.com/xzawed/KeyCloakSDK/blob/main/SECURITY.md)** | reporting, supported versions, what `1.0` means here |

## License

[Apache-2.0](https://github.com/xzawed/KeyCloakSDK/blob/main/php/LICENSE)
