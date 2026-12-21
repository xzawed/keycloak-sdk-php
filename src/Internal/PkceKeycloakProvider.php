<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use GuzzleHttp\Psr7\Utils;
use League\OAuth2\Client\Grant\AbstractGrant;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use League\OAuth2\Client\Token\AccessTokenInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Stevenmaguire\OAuth2\Client\Provider\Keycloak;
use Xzawed\Keycloak\Masking;

/**
 * The stevenmaguire Keycloak provider ignores the pkceMethod option (getPkceMethod() returns null).
 * This subclass enforces S256 PKCE. @internal
 *
 * The cap on token responses (the three grants client_credentials · refresh_token · authorization_code) is applied here too —
 * the two places where league sends the request and parses the body (`getResponse` · `parseResponse`) belong to this class.
 * The cap and its rationale are owned by `TokenResponseCap`.
 */
final class PkceKeycloakProvider extends Keycloak
{
    /**
     * `OidcEndpoints::authorization()` — set by `AuthClient`'s constructor. The authorization URL is browser-facing, so it
     * follows the config's `frontendUrl`; the token URL keeps upstream's `authServerUrl` (= serverUrl) base. Null keeps
     * upstream's own URL. Only `useAuthorizationEndpoint()` sets it — it is not a league constructor option.
     */
    private ?string $authorizationEndpoint = null;

    public function useAuthorizationEndpoint(string $url): void
    {
        $this->authorizationEndpoint = $url;
    }

    public function getBaseAuthorizationUrl(): string
    {
        return $this->authorizationEndpoint ?? parent::getBaseAuthorizationUrl();
    }

    /**
     * ⚠️ league puts `client_secret` on every grant (`AbstractProvider::getAccessToken`) — `client_secret=` empty for a
     * client with none. With no secret (`AuthClient` passes null for null and `""` — `ClientSecret`) the key is dropped, so
     * the grant identifies the client by its form `client_id` alone: the shape a public and a tls_client_auth client send.
     *
     * @param array<mixed> $params
     */
    protected function getAccessTokenRequest(array $params): RequestInterface
    {
        if ($this->clientSecret === null || $this->clientSecret === '') {
            unset($params['client_secret']);
        }

        return parent::getAccessTokenRequest($params);
    }

    protected function getPkceMethod(): string
    {
        return self::PKCE_METHOD_S256;
    }

    /**
     * The verifier the last `getAuthorizationUrl()` made, removed from this provider. ⚠️ league puts a verifier left here on
     * **every** grant as `code_verifier` (`AbstractProvider::getAccessToken`) — a pending user authorization's verifier rode
     * on the next client_credentials and refresh requests. So none stays here: the authorization request hands it to its
     * caller, and the code exchange sends its own as a request option (`AuthClient::exchangeCode`).
     */
    public function takePkceCode(): string
    {
        $verifier = (string) $this->pkceCode;
        $this->pkceCode = null;

        return $verifier;
    }

    /**
     * ⚠️ Upstream builds its token · authorization · logout URLs itself as `authServerUrl . '/realms/' . realm` — the raw
     * realm, so `a/b` went out as two segments and Guzzle folded `%2e%2e` away (`POST /protocol/openid-connect/token`,
     * `RealmIssuerSegmentTest`). They hang off the same issuer as `OidcEndpoints` (`RealmSegment`).
     */
    protected function getBaseUrlWithRealm(): string
    {
        return RealmSegment::issuer($this->authServerUrl, $this->realm);   // both set by `AuthClient`'s constructor
    }

    /**
     * league's `AccessToken` constructor throws an SPL `\InvalidArgumentException` when `access_token` is empty — that fell into
     * `AuthClient`'s catch-all as a transport failure while `ClientCredentialsTokenProvider` called the same response an auth
     * failure. A finished response with no usable access token is an auth failure, so the verdict is made here, before league,
     * and carried by `TokenResponseUnusable`. Usable = a string other than `""` and `"0"` (the strings league's `empty()`
     * refuses); a non-string used to reach `AuthClient::toTokenSet()`, which refused it with the same message.
     *
     * @param array<mixed> $response
     */
    protected function createAccessToken(array $response, AbstractGrant $grant): AccessTokenInterface
    {
        $access = $response['access_token'] ?? null;
        if (!\is_string($access) || $access === '' || $access === '0') {
            throw new TokenResponseUnusable();
        }
        try {
            return parent::createAccessToken($response, $grant);
        } catch (\InvalidArgumentException) {
            // Its one other refusal — an `expires_in` that is not numeric — fell into the same catch-all (measured 2026-11-11).
            throw new TokenResponseRefused('has an unusable expires_in');
        }
    }

    /**
     * An OAuth error response — thrown here, never by upstream: upstream built the exception message by concatenating `error`
     * and `error_description` from the body. An array `error` made that a `\TypeError` that `AuthClient` could only call a
     * transport failure (measured 2026-11-11: 400 `{"error":["invalid_grant"]}` → `KeycloakTransportError`), and an array beside
     * it an "Array to string conversion" warning (Grok leg). The message was never used — `AuthClient` builds its own from the
     * vetted code (`OAuthErrorCode`, which carries only a string) and `SanitizedCause` withholds this one.
     *
     * Which bodies are errors stays upstream's (a non-empty `error` — `0` and `false` are none), plus any array: upstream
     * skipped an empty one, so a 400 `{"error":[]}` went on to fail as "no usable access_token", a reason that was not the one
     * (.NET also refuses any `error` member that is present). Plus the string `"0"`, `0` and `false` in a JSON body —
     * upstream's `empty()` let them through, and the token beside them went out at a success status; in the nine a JSON
     * object with any `error` that is neither null nor `""` is an error response (`OAuthErrorCode::isErrorResponse` —
     * registry `token-response-residual-divergence` A). A form-encoded body is no JSON object, so it keeps upstream's
     * reading of `error` — and, being no `application/json`, its token is refused after it (`TokenContentType`). And the
     * status decides first: a 3xx · 4xx · 5xx that carried an
     * `access_token` and no `error` went on to `createAccessToken` and the three grants succeeded with it (review leg, on
     * `origin/main` too — the provider and the admin grant already refused it) — and so did any other 2xx: 200 is a token
     * response's only success (RFC 6749 §5.1), so a 201–299 fails as the 400 with the same body does (registry
     * `token-success-status-range-divergent`).
     *
     * @param mixed $data
     */
    protected function checkResponse(ResponseInterface $response, $data): void
    {
        $error = \is_array($data) ? $data['error'] ?? null : null;
        // `$data` is a decoded JSON body, a form-encoded one (league `parse_str`) or upstream's `['jwt' => …]` — of those, only the
        // form can carry an `error` without being a JSON object.
        $json = !str_contains($this->getContentType($response), 'urlencoded');
        if ($response->getStatusCode() > 200 || \is_array($error) || (bool) $error || ($json && OAuthErrorCode::isErrorResponse($data))) {
            throw new IdentityProviderException('OAuth error response', $response->getStatusCode(), $data);
        }
        // A 200 that is no error response is a token only when labelled application/json (`TokenContentType`) — upstream
        // parsed `text/plain`, form-encoded and unlabelled bodies alike. That holds whatever the body is: one upstream could
        // not make an array of failed on its own afterwards ("Expected JSON" — `token endpoint returned unexpected
        // response`, measured on main aa0a5339 for `text/plain` `not json`), the label is judged first now (the nine).
        if (!TokenContentType::isJson($response->getHeaderLine('Content-Type'))) {
            throw new TokenResponseRefused('Content-Type is not application/json');
        }
        // A JSON body naming a member twice reaches here as its text (`parseResponse`) — no member of it is used.
        if (\is_string($data) && JsonMembers::namesAMemberTwice($data)) {
            throw new TokenResponseRefused('names a member more than once');   // = JsonMembers::REFUSED_TOKEN
        }
        parent::checkResponse($response, $data);
        // Then an id_token over the validator's cap — before league builds the token, whatever the nonce (`IdTokenCap`).
        if (IdTokenCap::exceeds($data)) {
            throw new TokenResponseRefused(IdTokenCap::WHY);
        }
    }

    /**
     * Attaches the capped sink (`TokenResponseCap::sink()`) to league's `send($request)` — curl cuts the transfer at the chunk
     * that passes cap+1 bytes. A request that ends that way goes out as `ResponseTooLarge`, not as a Guzzle exception
     * (`AuthClient` turns it into `KeycloakTransportError`). The body of an error status (4xx · 5xx) passes through the same
     * sink too — league reads that body with `parseResponse()`.
     */
    public function getResponse(RequestInterface $request): ResponseInterface
    {
        $sink = TokenResponseCap::sink();
        try {
            return $this->getHttpClient()->send($request, ['sink' => $sink]);
        } catch (\Throwable $e) {
            if (TokenResponseCap::overflowed($sink)) {
                throw new ResponseTooLarge('token response');
            }
            if (ResponseFailure::undecodable($e)) {
                throw new TokenResponseRefused('could not be decoded');   // its head and body arrived (`ResponseFailure`)
            }
            throw $e;
        }
    }

    /**
     * Reads the body **once, only up to the cap** (`TokenResponseCap::read`) and produces the same value as upstream
     * (stevenmaguire `Keycloak::parseResponse` → league `AbstractProvider::parseResponse`). ⚠️ Upstream read the body **twice**
     * with `(string)` and held two copies (measured: with a 32 MiB body, at Keycloak.php:394 and AbstractProvider.php:786 —
     * the league lane's peak was twice that of the other lanes).
     *
     * The shape of a token or OAuth error response — a content type that is not `jwt` · `urlencoded` and a body that is a JSON
     * object with string keys — is parsed right here (the same `json_decode($content, true)` as upstream's branch for it).
     * Anything else (the rare branches: jwt · urlencoded · a body that is not JSON or not an object) hands the read body to
     * upstream as is and lets upstream parse it — to keep upstream's exceptions, its weak-mode return type coercion (scalar →
     * string, null → TypeError) and even integer keys the same (only in those branches are two copies within the cap
     * accepted). Differential test against upstream: `PkceKeycloakProviderParseTest`.
     *
     * @return string|array<string, mixed>
     */
    protected function parseResponse(ResponseInterface $response): string|array
    {
        $content = TokenResponseCap::read($response->getBody());
        if ($content === null) {
            throw new ResponseTooLarge('token response');
        }
        $type = $this->getContentType($response);
        if (!str_contains($type, 'jwt') && !str_contains($type, 'urlencoded')) {
            $parsed = json_decode($content, true);
            if (\is_array($parsed)) {
                if (JsonMembers::namesAMemberTwice($content)) {
                    // Some object in it names a member twice — the array kept the last value of each. Its text goes on instead,
                    // so no member is read: an error status carries no code, a 200 is refused (`checkResponse`).
                    return $content;
                }
                $object = self::stringKeyed($parsed);
                if ($object !== null) {
                    return $object;
                }
            }
        }

        return parent::parseResponse($response->withBody(Utils::streamFor($content)));
    }

    /**
     * 키가 전부 문자열인 배열(JSON 객체)이면 같은 순서·같은 값의 배열, 아니면 null.
     *
     * @param array<mixed> $a
     * @return array<string, mixed>|null
     */
    private static function stringKeyed(array $a): ?array
    {
        $out = [];
        foreach ($a as $k => $v) {
            if (!\is_string($k)) {
                return null;
            }
            $out[$k] = $v;
        }

        return $out;
    }

    /**
     * ⚠️ The dump family prints league's properties as they are — without this hook, `var_dump` printed the client secret and
     * the **live PKCE verifier** (`pkceCode`, filled by `createAuthorizationRequest()`) verbatim
     * (measured 2026-09-26). `encryptionKey` is the private key for encrypted tokens, so it is hidden as well.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'authServerUrl' => $this->authServerUrl,
            'realm' => $this->realm,
            'clientId' => $this->clientId,
            'clientSecret' => $this->clientSecret === null || $this->clientSecret === '' ? $this->clientSecret : Masking::mask($this->clientSecret),
            'redirectUri' => $this->redirectUri,
            'pkceCode' => $this->pkceCode === null ? null : Masking::mask($this->pkceCode),
            'encryptionKey' => $this->encryptionKey === null ? null : Masking::mask($this->encryptionKey),
        ];
    }
}
