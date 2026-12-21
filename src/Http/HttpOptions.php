<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Http;

use GuzzleHttp\Handler\CurlFactory;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\Handler\CurlMultiHandler;
use GuzzleHttp\Handler\Proxy;
use GuzzleHttp\Handler\StreamHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\TransportSharing;
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\Internal\CaOnlyCurlFactory;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * Common options for every Guzzle client the SDK creates. Two places (KeycloakClient · Admin\AdminClient) each held
 * the same array, and if even one hardening item drifts apart, only that path silently becomes vulnerable —
 * gathering them in one place removes that possibility and also lets tests inspect the SDK's settings directly.
 *
 * @internal Not a consumer API. It depends on the underlying library's option shape, so it is not kept as a public contract.
 */
final class HttpOptions
{
    /**
     * @return array<string, mixed>
     */
    public static function guzzle(KeycloakConfig $config): array
    {
        // TLS 신뢰 앵커 · 클라이언트 신원(`KeycloakConfig::tlsCaFile()` 등) — 두 클라이언트(KeycloakClient · AdminClient)가 이 배열을
        // 함께 쓰므로 auth(league) · JWKS · admin(fschmtt + 그 자기 그랜트) 전부에 걸린다. 미설정이면 오늘 배열 그대로다.
        // 인증서만 있고 키가 없으면 `ssl_key` 를 넣지 않는다 — curl 은 키를 인증서 파일에서 찾는다(키를 함께 담은 PEM).
        $tls = [];
        if ($config->tlsClientCert() !== null) {
            $tls['cert'] = $config->tlsClientCert();
        }
        if ($config->tlsClientKey() !== null) {
            $tls['ssl_key'] = $config->tlsClientKey();
        }

        return [
            'connect_timeout' => $config->connectTimeout,
            'timeout' => $config->readTimeout,
            'verify' => $config->tlsCaFile() ?? true,
            'http_errors' => true,
            // SSRF 하드닝: back-channel 요청은 3xx를 따라가지 않는다.
            // ⚠️ Guzzle은 진입점마다 기본값이 다르다 — PSR-18 `sendRequest()`는 미추종이지만
            // `request()`는 **추종**한다(RedirectMiddleware::$defaultSettings). 이 SDK는 둘 다
            // 쓰므로 명시하지 않으면 `request()` 경로(introspect·logout·token 그랜트·admin REST)만
            // 뚫린다. 실측: `client_secret_basic` 헤더가 리다이렉트 대상으로 재전송됐고, logout은
            // 302를 따라간 뒤 **정상 반환**했다(세션이 살아 있는데 폐기됐다고 믿게 된다).
            // Java·Kotlin·Go·.NET·Rust·Ruby와 동형. authorization-code의 redirect_uri와는 무관하다.
            'allow_redirects' => false,
        ] + $tls;
    }

    /**
     * The handler stack for every Guzzle client the SDK creates: Guzzle's default stack plus one middleware that sends
     * every POST on a fresh connection (`CURLOPT_FRESH_CONNECT`). GET, PUT and DELETE keep reusing idle connections.
     *
     * ⚠️ Why: when a reused connection breaks before any response byte, libcurl sends the request again on a new
     * connection, whatever the method (measured 2026-12-20, curl 8.23.0). With no response byte the server may already
     * have processed it, so a code exchange, a rotating refresh, a logout or an admin create ran twice. On a fresh
     * connection curl does not resend (cURL error 52) — the call fails with a transport error instead, as in the
     * other eight SDKs (`ReusedConnectionPostTest`). Without ext-curl Guzzle's stream handler opens a connection per
     * request anyway, and the option is ignored.
     *
     * With `tlsCaFile` set, the curl handlers' handle factories are wrapped in `CaOnlyCurlFactory` so that file replaces
     * the default trust list (its docblock says why `verify` alone does not); unset, the handler is Guzzle's default.
     */
    public static function stack(KeycloakConfig $config): HandlerStack
    {
        $ca = $config->tlsCaFile();
        // 빈 경로는 설정이 이미 거부한다(`tlsCaFile is not a readable file`) — 여기서는 타입을 좁힐 뿐이다.
        $stack = HandlerStack::create($ca === null || $ca === '' ? null : self::caOnlyHandler($ca));
        $stack->push(static fn (callable $next): \Closure => static function (RequestInterface $request, array $options) use ($next) {
            if ($request->getMethod() === 'POST') {
                $curl = is_array($options['curl'] ?? null) ? $options['curl'] : [];
                $options['curl'] = [\CURLOPT_FRESH_CONNECT => true] + $curl;
            }

            return $next($request, $options);
        }, 'post_fresh_connect');

        return $stack;
    }

    /**
     * Guzzle's default handler (`Utils::chooseHandler()` with no handler options — no transport sharing, no connection
     * caps) rebuilt with `CaOnlyCurlFactory` around each curl handler's own factory (CurlMultiHandler 50, CurlHandler 3
     * handles). Null when this PHP cannot use curl — `HandlerStack::create()` then picks the stream handler as it would.
     *
     * @param non-empty-string $ca
     *
     * @return (callable(RequestInterface, array<mixed>): PromiseInterface)|null
     */
    private static function caOnlyHandler(string $ca): ?callable
    {
        // Guzzle 의 판정(`Utils::createCurlHandler` · `CurlVersion::supportsCurlHandler` — @internal 이라 부르지 않는다)과 같은 조건이다.
        $version = \function_exists('curl_version') ? (\curl_version()['version'] ?? null) : null;
        if (!\defined('CURLOPT_CUSTOMREQUEST') || !\is_string($version) || version_compare($version, '7.21.2', '<')) {
            return null;
        }
        $multi = static fn (): CurlMultiHandler => new CurlMultiHandler(['handle_factory' => new CaOnlyCurlFactory(new CurlFactory(50), $ca)]);
        $easy = static fn (): CurlHandler => new CurlHandler(['handle_factory' => new CaOnlyCurlFactory(new CurlFactory(3), $ca)]);
        if (\function_exists('curl_multi_exec') && \function_exists('curl_exec')) {
            $handler = Proxy::wrapSync($multi(), $easy());
        } elseif (\function_exists('curl_exec')) {
            $handler = $easy();
        } elseif (\function_exists('curl_multi_exec')) {
            $handler = $multi();
        } else {
            return null;
        }
        $fopen = \ini_get('allow_url_fopen'); // Guzzle 은 이 값의 참거짓을 본다 — false · '' · '0' 이 거짓이다
        if ($fopen === false || $fopen === '' || $fopen === '0') {
            return $handler;
        }
        // 기본값과 같은 모양 — 스트림 핸들러 하나를 TLS 1.2 대체 경로와 `stream` 요청 경로가 함께 쓴다.
        $streamHandler = new StreamHandler(['transport_sharing' => TransportSharing::NONE]);

        return Proxy::wrapStreaming(Proxy::wrapTlsFallback($handler, $streamHandler), $streamHandler);
    }
}
