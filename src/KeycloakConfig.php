<?php

declare(strict_types=1);

namespace Xzawed\Keycloak;

use GuzzleHttp\Psr7\Exception\MalformedUriException;
use GuzzleHttp\Psr7\Uri;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Internal\RedirectUri;

/**
 * 불변 설정. 시크릿은 PHP 관용상 string이며 마스킹으로 심층방어(char[] 소거는 PHP에서 불가 — 과대광고 금지).
 */
/**
 * ⚠️ __toString alone is not enough — the promoted properties are public, so json_encode() emits clientSecret
 * verbatim. That is why JsonSerializable is implemented as well.
 * Limit: __debugInfo() covers var_dump()/print_r()/debug_zval_dump() but **cannot cover
 * var_export()** (measured on PHP 8.3.32 — it prints even private properties verbatim). get_object_vars(),
 * an (array) cast, foreach and reading the public properties are also outside the boundary. Do not oversell this — it is
 * defence in depth against accidental logging, not a confidentiality boundary.
 */
final readonly class KeycloakConfig implements \JsonSerializable
{
    /**
     * The **single definition site** of the default JWKS minimum refetch interval (seconds). It is the DoS amplification cap,
     * and all nine languages are aligned on the same value — `scripts/test/test-security-defaults.sh` checks the nine
     * languages' code and the consumer docs together.
     *
     * ⚠️ Do not write this number anywhere else. It used to be written **twice** — 30 here and 60 in the `Jwks\JwksStore`
     * constructor — and since `JwksStore` is a `final class` with a public constructor, a consumer who constructed it
     * directly (not through the facade) got 60, not the 30 the docs state.
     */
    public const DEFAULT_JWKS_MIN_REFETCH_SECONDS = 30;

    /** The default of `$adminServerVersion` — the Keycloak server line the integration suite runs against. */
    public const DEFAULT_ADMIN_SERVER_VERSION = '26.6.0';

    /** `<field> must be an absolute http(s) URL: <reason>` — serverUrl 과 frontendUrl 이 같은 규칙 · 같은 문구를 쓴다. */
    private const URL_ERROR_SUFFIX = ' must be an absolute http(s) URL: ';

    public string $serverUrl;

    /**
     * 정규형 공개 URL, 없으면 null — 읽기는 `frontendUrl()` 이다. ⚠️ public 프로퍼티로 두지 않는다: API 게이트
     * (`scripts/check-php-api-compat.mjs`)가 public 프로퍼티 추가(V019)를 면제하지 않아, 1.x 에서 그것은 MAJOR 로 막힌다.
     */
    private ?string $frontendUrl;

    /** TLS 신뢰 앵커 · 클라이언트 신원 경로(읽기는 같은 이름의 메서드) — public 프로퍼티가 아닌 까닭은 `$frontendUrl` 와 같다(V019). */
    private ?string $tlsCaFile;

    private ?string $tlsClientCert;

    private ?string $tlsClientKey;

    /** 클라이언트 인증 방식, 없으면 null(기본) — 읽기는 `clientAuthentication()`. public 프로퍼티가 아닌 까닭은 `$frontendUrl` 와 같다(V019). */
    private ?ClientAuthentication $clientAuthentication;

    /** @var list<string> */
    public array $scopes;

    /**
     * @var list<string> Pin of the algorithms allowed for JWT signature verification (default RS256). Each must be one
     *      `JwtValidator::verifiableSignatureAlgorithms()` returns, exactly cased — otherwise construction throws
     *      KeycloakConfigError (`unsupported signature algorithm: <name>`).
     */
    public array $signatureAlgorithms;

    /**
     * @param array<int, string> $scopes
     * @param array<int, string> $signatureAlgorithms
     * @param string|null $frontendUrl The public URL browsers use and that Keycloak writes in the token `iss` (its
     *   hostname, or the realm's Frontend URL) when it differs from `serverUrl`, the URL the SDK itself calls. Details:
     *   {@see self::frontendUrl()}.
     * @param string|null $tlsCaFile Path to a PEM file of CA certificates trusted for every HTTPS request. Details:
     *   {@see self::tlsCaFile()}.
     * @param string|null $tlsClientCert Path to a PEM client certificate presented on every HTTPS request (mutual TLS).
     *   Details: {@see self::tlsClientCert()}.
     * @param string|null $tlsClientKey Path to the PEM private key of `$tlsClientCert`. Details: {@see self::tlsClientKey()}.
     * @param ClientAuthentication|null $clientAuthentication How the client authenticates when not by a secret — e.g.
     *   `ClientAuthentication::tlsClientAuth()`. Details: {@see self::clientAuthentication()}.
     */
    public function __construct(
        string $serverUrl,
        public string $realm,
        public string $clientId,
        #[\SensitiveParameter] public ?string $clientSecret = null,
        array $scopes = ['openid'],
        public float $connectTimeout = 5.0,
        public float $readTimeout = 10.0,
        public int $clockSkew = 30,
        /**
         * The callback URL `createAuthorizationRequest()` sends when it is given none. When set, it must be an absolute URI
         * without a fragment that Keycloak can parse (RFC 6749 §3.1.2 · RFC 3986 §2) — otherwise construction throws
         * KeycloakConfigError. It is kept and sent exactly as given.
         */
        public ?string $redirectUri = null,
        array $signatureAlgorithms = ['RS256'],
        /** Minimum interval (seconds) between JWKS refetches caused by an unresolved kid — the DoS amplification cap. The default is the constant above. */
        public int $jwksMinRefetchSeconds = self::DEFAULT_JWKS_MIN_REFETCH_SECONDS,
        /**
         * The value the token's aud must contain (default null = clientId). A stock realm does not put clientId in a
         * client-credentials token's aud, so either set the resource/audience the realm actually issues, or add an
         * audience mapper to the Keycloak client. It applies only to access tokens (`validate()`) — an id_token's aud
         * (`validateIdToken()`, and the one `exchangeCode()` checks) is always checked against clientId (OIDC Core §3.1.3.7).
         */
        public ?string $expectedAudience = null,
        /**
         * The Keycloak server version (`x.y.z`) the admin facade tells its underlying client, so that client never asks
         * the server (`GET /admin/serverinfo`). Keycloak 26.4+ hides the version there from an account without
         * manage-realm, which used to fail every admin call made with a least-privilege service account. Default: the
         * server line this SDK is verified against. Set it to your server's version if the two differ by a major.
         */
        public string $adminServerVersion = self::DEFAULT_ADMIN_SERVER_VERSION,
        ?string $frontendUrl = null,
        ?string $tlsCaFile = null,
        ?string $tlsClientCert = null,
        ?string $tlsClientKey = null,
        ?ClientAuthentication $clientAuthentication = null,
    ) {
        if (trim($serverUrl) === '') {
            throw new KeycloakConfigError('serverUrl is required');
        }
        // 후행 슬래시 제거(엔드포인트 조립 규약) — 검사는 뗀 값으로, 공백 · 제어 문자 규칙만 받은 그대로 본다.
        $strippedServerUrl = rtrim($serverUrl, '/');
        self::checkServerUrl('serverUrl', $serverUrl, $strippedServerUrl);
        // 정확히 "" 는 「없음」이다(= serverUrl). 그 밖의 값은 serverUrl 과 같은 검사 · 같은 정규형 — 공백뿐인 값도 공백 거부다.
        $strippedFrontendUrl = $frontendUrl === null || $frontendUrl === '' ? null : rtrim($frontendUrl, '/');
        if ($frontendUrl !== null && $strippedFrontendUrl !== null) {
            self::checkServerUrl('frontendUrl', $frontendUrl, $strippedFrontendUrl);
        }
        if (trim($this->realm) === '') {
            throw new KeycloakConfigError('realm is required');
        }
        // 정확히 "." · ".." 는 URL 경로의 dot-segment 라 realm 이 경로에서 접혀 사라진다(GET /admin/users/u1). 그 밖의 값은 건드리지 않는다.
        if ($this->realm === '.' || $this->realm === '..') {
            throw new KeycloakConfigError('realm cannot be "." or ".."');
        }
        if (trim($this->clientId) === '') {
            throw new KeycloakConfigError('clientId is required');
        }
        if ($signatureAlgorithms === []) {
            // 빈 집합은 alg 핀을 무력화한다(핀 없이는 alg 혼동에 노출) — 거부한다.
            throw new KeycloakConfigError('signatureAlgorithms must be non-empty');
        }
        // 검증기가 공개 JWK 로 검증하는 이름만 받는다(대소문자 그대로) — 그 밖(`rs256` · `none` · HS* · 오타)은 만들어진 뒤 모든
        // 토큰을 「algorithm not allowed」 로 거부하는 설정이었다. 처음 걸린 이름을 싣는다 — 소비자가 쓴 설정값이다.
        $verifiable = JwtValidator::verifiableSignatureAlgorithms();
        foreach ($signatureAlgorithms as $name) {
            if (!\in_array($name, $verifiable, true)) {
                throw new KeycloakConfigError('unsupported signature algorithm: ' . $name);
            }
        }
        if ($this->jwksMinRefetchSeconds < 0) {
            throw new KeycloakConfigError('jwksMinRefetchSeconds must be >= 0');
        }
        // 실측(3초 지연 스텁): 0.0 은 Guzzle 이 타임아웃 없이 지연 전체를 기다리고, -1.0 은 호출이
        // 즉시 실패한다. 둘 다 쓸 수 없는 설정인데 생성이 조용히 됐다 — 유한하고 0보다 커야 한다.
        // clockSkew 음수도 거부한다.
        if (!is_finite($this->connectTimeout) || $this->connectTimeout <= 0.0) {
            throw new KeycloakConfigError('connectTimeout must be > 0');
        }
        if (!is_finite($this->readTimeout) || $this->readTimeout <= 0.0) {
            throw new KeycloakConfigError('readTimeout must be > 0');
        }
        if ($this->clockSkew < 0) {
            throw new KeycloakConfigError('clockSkew must be >= 0');
        }
        // fschmtt 의 `Builder::withVersion()` 과 같은 모양(`/^\d+\.\d+\.\d+$/D`) — 그쪽이 admin 첫 호출에서 던지기 전에 설정에서 거부한다.
        if (preg_match('/\A\d+\.\d+\.\d+\z/', $this->adminServerVersion) !== 1) {
            throw new KeycloakConfigError('adminServerVersion must be x.y.z (e.g. 26.6.0)');
        }
        // createAuthorizationRequest(null) 이 보내는 값이다 — 호출당 값과 같은 규칙(RFC 6749 §3.1.2 · RFC 3986 §2). 고쳐 쓰지 않는다.
        // null 은 허용한다 — 클라이언트가 호출마다 값을 줄 수 있다(둘 다 없으면 그 호출이 R1 이다).
        if ($this->redirectUri !== null) {
            RedirectUri::check($this->redirectUri);
        }
        // TLS 신뢰 앵커 · 클라이언트 신원(아홉 언어 계약의 경로 언어 몫 — Python · PHP · Ruby). 키만 있고 인증서가 없으면 거부하고,
        // 인증서만은 받는다(키를 함께 담은 PEM). PEM 해석은 전송(Guzzle → curl/OpenSSL)의 몫이다.
        if ($tlsClientKey !== null && $tlsClientCert === null) {
            throw new KeycloakConfigError('tlsClientKey requires tlsClientCert');
        }
        $this->tlsCaFile = self::readableFile('tlsCaFile', $tlsCaFile);
        $this->tlsClientCert = self::readableFile('tlsClientCert', $tlsClientCert);
        $this->tlsClientKey = self::readableFile('tlsClientKey', $tlsClientKey);
        // 인증서로 인증하는 클라이언트에 시크릿을 함께 주면 어느 쪽을 보낼지가 모호하다 — 설정 오류다(값은 싣지 않는다). `""` 는 시크릿
        // 없음이다(요청 모양 · admin 거부와 같은 판정 — `Internal\ClientSecret`).
        if ($clientAuthentication !== null && $this->clientSecret !== null && $this->clientSecret !== '') {
            throw new KeycloakConfigError('clientSecret must not be set when client authentication is ' . $clientAuthentication->method());
        }
        $this->clientAuthentication = $clientAuthentication;
        // 정규형 — issuer · OIDC 엔드포인트 · JWKS · admin 기반 URL · admin 자기 그랜트가 전부 이 값에서 나온다.
        $this->serverUrl = self::canonicalServerUrl($strippedServerUrl);
        // 공개 URL — issuer 와 브라우저용 인가 · 로그아웃 URL 만 이것에서 나온다(`OidcEndpoints`). 요청은 전부 serverUrl 로 간다.
        $this->frontendUrl = $strippedFrontendUrl === null ? null : self::canonicalServerUrl($strippedFrontendUrl);
        $this->scopes = array_values($scopes);
        $this->signatureAlgorithms = array_values($signatureAlgorithms);
    }

    /**
     * 읽을 수 있는 파일 경로인가 — 열어 보는 것으로 잰다(`is_readable` 은 Windows ACL 을 보지 않는다). 오류는 필드 이름만 싣는다
     * (경로 · 내용을 인용하지 않는다). `@` 는 fopen 의 경고(경로를 인용한다)를 삼킨다 — 판정은 반환값이다.
     */
    private static function readableFile(string $field, ?string $path): ?string
    {
        if ($path === null) {
            return null;
        }
        $handle = $path !== '' && !str_contains($path, "\0") && is_file($path) ? @fopen($path, 'rb') : false;
        if ($handle === false) {
            throw new KeycloakConfigError($field . ' is not a readable file');
        }
        fclose($handle);

        return $path;
    }

    /**
     * A broken serverUrl (or frontendUrl — `$field` names which) is a config error at construction, not a transport error
     * on the first call. The parser is Guzzle's `Uri` — the one the SDK's HTTP stack reads the URL with (`parse_url` alone
     * reads `http://[::1` as host `[:`, port 1). The message carries only a short reason: Guzzle's messages quote the
     * input, so the cause is dropped.
     */
    private static function checkServerUrl(string $field, string $input, string $url): void
    {
        $refuse = static fn (string $reason): KeycloakConfigError
            => new KeycloakConfigError($field . self::URL_ERROR_SUFFIX . $reason);
        if (preg_match('/[\x00-\x20\x7F]/', $input) === 1) {
            throw $refuse('contains whitespace or control characters');
        }
        if (preg_match('~\Ahttps?://~i', $url) !== 1) {
            throw $refuse('scheme must be http or https');
        }
        // 포트 글자는 직접 판정한다 — parse_url 은 5자 넘는 글자(`kc:018090`)를 거부하고 `kc:8a` 를 8 로 받는다.
        // Guzzle 에는 그 자리만 바꿔 넘긴다(앞 0 뗀 값, 판정에서 떨어질 글자는 `1`) — 나머지 모양은 그대로 본다.
        $portText = null;
        $port = null;
        $parsed = $url;
        $span = self::portSpan($url);
        if ($span !== null) {
            [$at, $length] = $span;
            $portText = substr($url, $at, $length);
            $port = self::portValue($portText);
            if ($portText !== '') {
                $parsed = substr_replace($url, (string) ($port ?? 1), $at, $length);
            }
        }
        try {
            $uri = new Uri($parsed);
        } catch (MalformedUriException) {
            throw $refuse('unparseable');
        }
        // Guzzle 은 `http://[]` 를 host `[]` 로 받는다 — 괄호 안이 비면 host 가 없는 것이다.
        if (trim($uri->getHost(), '[]') === '') {
            throw $refuse('missing host');
        }
        // 포트 글자는 ASCII 숫자 · 값 1–65535 만 — 빈 포트(`host:`)도 밖이다(Guzzle 은 그것을 "포트 없음"으로 읽는다).
        if ($portText !== null && $port === null) {
            throw $refuse('port out of range');
        }
        if (str_contains($url, '?') || str_contains($url, '#')) {
            throw $refuse('query or fragment not allowed');
        }
        // userinfo 는 Keycloak 이 iss 에 쓰지 않는다 — 받으면 모든 토큰이 issuer 불일치로 거부된다.
        if (str_contains(self::splitAuthority($url)[1], '@')) {
            throw $refuse('userinfo not allowed');
        }
    }

    /**
     * `scheme://authority/rest` → [scheme, authority, rest] — the authority runs from after `://` to the first `/` (or
     * the end). Plain string operations: a URL library's re-serialisation lowercases the host (Guzzle does).
     *
     * @return array{string, string, string}
     */
    private static function splitAuthority(string $url): array
    {
        $sep = (int) strpos($url, '://');   // checkServerUrl 이 `https?://` 로 시작함을 이미 봤다
        $scheme = substr($url, 0, $sep);
        $after = substr($url, $sep + 3);
        $slash = strpos($after, '/');
        if ($slash === false) {
            return [$scheme, $after, ''];
        }

        return [$scheme, substr($after, 0, $slash), substr($after, $slash)];
    }

    /**
     * Where the port text sits in the URL — [offset, length], or null without a `:` separator. The authority ends at the
     * first `/`, `?` or `#`; the port follows the last `:` past any userinfo (`@`), or for an IPv6 literal the `:` right
     * after `]`. An unclosed bracket or anything else after `]` gives null, so Guzzle sees the URL unchanged and refuses it.
     *
     * @return array{int, int}|null
     */
    private static function portSpan(string $url): ?array
    {
        $start = (int) strpos($url, '://') + 3;   // checkServerUrl 이 `https?://` 로 시작함을 이미 봤다
        $authority = substr($url, $start, strcspn($url, '/?#', $start));
        $at = strrpos($authority, '@');
        $hostStart = $at === false ? 0 : $at + 1;
        $hostPort = substr($authority, $hostStart);
        if (str_starts_with($hostPort, '[')) {
            $close = strpos($hostPort, ']');
            if ($close === false || ($hostPort[$close + 1] ?? '') !== ':') {
                return null;
            }
            $colon = $close + 1;
        } else {
            $colon = strrpos($hostPort, ':');
            if ($colon === false) {
                return null;
            }
        }

        return [$start + $hostStart + $colon + 1, strlen($hostPort) - $colon - 1];
    }

    /** ASCII digits only, of any length; the value with leading zeros dropped must be 1–65535 — else null. */
    private static function portValue(string $text): ?int
    {
        if (preg_match('/\A[0-9]+\z/', $text) !== 1) {
            return null;
        }
        $digits = ltrim($text, '0');
        if (strlen($digits) > 5) {
            return null;
        }
        $value = (int) $digits;

        return $value >= 1 && $value <= 65535 ? $value : null;
    }

    /**
     * host[:port] → [host, port text] — null without a separator, '' for `host:`. An IPv6 literal's port follows `]`
     * (Guzzle already refused anything else there).
     *
     * @return array{string, string|null}
     */
    private static function splitPort(string $hostPort): array
    {
        if (str_starts_with($hostPort, '[')) {
            $close = (int) strpos($hostPort, ']');   // Guzzle 이 닫히지 않은 괄호를 이미 거부했다
            $tail = substr($hostPort, $close + 1);

            return [substr($hostPort, 0, $close + 1), $tail === '' ? null : substr($tail, 1)];
        }
        $colon = strrpos($hostPort, ':');

        return $colon === false ? [$hostPort, null] : [substr($hostPort, 0, $colon), substr($hostPort, $colon + 1)];
    }

    /**
     * The canonical form of an already-checked serverUrl — what Keycloak writes in `iss`: scheme lowercased, host verbatim
     * (case kept), the port without leading zeros and dropped when it is the scheme default, the path verbatim.
     */
    private static function canonicalServerUrl(string $url): string
    {
        [$scheme, $authority, $rest] = self::splitAuthority($url);
        $scheme = strtolower($scheme);
        [$host, $port] = self::splitPort($authority);
        // checkServerUrl 이 포트 글자를 ASCII 숫자(값 1–65535)로만 남겼다 — 앞 0 · 스킴 기본 포트를 뗀다.
        if ($port !== null) {
            $digits = ltrim($port, '0');
            $port = ($scheme === 'https' ? '443' : '80') === $digits ? null : $digits;
        }

        return $scheme . '://' . $host . ($port === null ? '' : ':' . $port) . $rest;
    }

    /**
     * The public URL browsers use and that Keycloak writes in the token `iss` (its hostname, or the realm's Frontend URL)
     * when it differs from `serverUrl`, the URL the SDK itself calls — e.g. Keycloak behind a proxy, reached internally
     * at `serverUrl`. When set, the expected issuer, the authorization URL and the browser logout URL
     * (`AuthClient::logoutUrl()`) come from it; token, introspection, logout, JWKS and admin requests still go to
     * `serverUrl`. Unset or exactly `""` means `serverUrl` (and reads back as null). Validated and canonicalised like
     * `serverUrl` — an invalid value throws KeycloakConfigError (`frontendUrl must be an absolute http(s) URL: <reason>`)
     * at construction, never echoing it.
     */
    public function frontendUrl(): ?string
    {
        return $this->frontendUrl;
    }

    /**
     * Path to a PEM file of CA certificates trusted for every HTTPS request the SDK sends (auth, JWKS, admin and its token
     * grant), or null. When set it **replaces** the default trust store — only these CAs are trusted. Certificate and
     * hostname verification always stay on. Unset (null, the default) keeps the default trust. A path that is not a
     * readable file throws KeycloakConfigError (`tlsCaFile is not a readable file`) at construction.
     */
    public function tlsCaFile(): ?string
    {
        return $this->tlsCaFile;
    }

    /**
     * Path to a PEM client certificate presented on every HTTPS request the SDK sends (mutual TLS), or null. It may also
     * hold the private key; otherwise set `tlsClientKey`. A path that is not a readable file throws KeycloakConfigError
     * (`tlsClientCert is not a readable file`) at construction.
     */
    public function tlsClientCert(): ?string
    {
        return $this->tlsClientCert;
    }

    /**
     * Path to the PEM private key (unencrypted) of `tlsClientCert`, or null. Setting it without `tlsClientCert` throws
     * KeycloakConfigError (`tlsClientKey requires tlsClientCert`); a path that is not a readable file throws
     * `tlsClientKey is not a readable file`.
     */
    public function tlsClientKey(): ?string
    {
        return $this->tlsClientKey;
    }

    /**
     * How the client authenticates when not by a client secret, or null (the default). With null, a configured
     * `clientSecret` is sent as before — in the body of the token grants, the token provider and logout, as HTTP Basic on
     * introspection — and with no secret (null or `""`) only `client_id` is sent, as a form field. With
     * `ClientAuthentication::tlsClientAuth()` (RFC 8705 §2) the client is confidential but authenticates by its TLS client
     * certificate: every request sends `client_id` as a form field with no `client_secret` and no `Authorization` header,
     * and `KeycloakClient::admin()` does not require a secret. A non-empty `clientSecret` alongside it throws
     * KeycloakConfigError (`clientSecret must not be set when client authentication is tls_client_auth`) at construction.
     * No `tlsClientCert` is required — a mesh or a proxy may present the certificate. With
     * `ClientAuthentication::privateKeyJwt()` (OIDC Core §9) every such request sends `client_assertion_type` and a newly
     * signed `client_assertion` instead, likewise with no `client_secret`, no `Authorization` header and no secret needed
     * for `admin()`; a `clientSecret` alongside it throws `clientSecret must not be set when client authentication is
     * private_key_jwt`.
     */
    public function clientAuthentication(): ?ClientAuthentication
    {
        return $this->clientAuthentication;
    }

    public function __toString(): string
    {
        return sprintf(
            'KeycloakConfig(serverUrl=%s, realm=%s, clientId=%s, clientSecret=%s%s)',
            $this->serverUrl,
            $this->realm,
            $this->clientId,
            Masking::mask($this->clientSecret),
            // 기본(null)이면 예전 문자열 그대로 — 설정했을 때만 방식 이름을 붙인다.
            $this->clientAuthentication === null ? '' : ', clientAuthentication=' . $this->clientAuthentication->method(),
        );
    }

    /** @return array<string,mixed> */
    public function jsonSerialize(): array
    {
        return [
            'serverUrl' => $this->serverUrl,
            'realm' => $this->realm,
            'clientId' => $this->clientId,
            'scopes' => $this->scopes,
            'signatureAlgorithms' => $this->signatureAlgorithms,
            'connectTimeout' => $this->connectTimeout,
            'readTimeout' => $this->readTimeout,
            'clockSkew' => $this->clockSkew,
            'redirectUri' => $this->redirectUri,
            'jwksMinRefetchSeconds' => $this->jwksMinRefetchSeconds,
            'expectedAudience' => $this->expectedAudience,
            'adminServerVersion' => $this->adminServerVersion,
            'frontendUrl' => $this->frontendUrl,
            'clientAuthentication' => $this->clientAuthentication?->method(),
            'clientSecret' => Masking::mask($this->clientSecret),
        ];
    }

    /**
     * ⚠️ The dump family (`var_dump` · `print_r` · `debug_zval_dump`) **bypasses `__toString` and `jsonSerialize` and
     * reads the properties directly**. This hook covers that path (measured on PHP 8.3.32 — `print_r` honors this hook
     * too. ⚠️ **`var_export` does not honor it and prints even the private ones verbatim** — that is a boundary no hook
     * can close).
     *
     * The masking is not defined in two places — this delegates to `jsonSerialize()`, which is already masked.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return $this->jsonSerialize();
    }
}
