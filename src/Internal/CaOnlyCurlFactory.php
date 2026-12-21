<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use GuzzleHttp\Handler\CurlFactoryInterface;
use GuzzleHttp\Handler\EasyHandle;
use Psr\Http\Message\RequestInterface;

/**
 * Makes the configured CA file (`KeycloakConfig::tlsCaFile()`) the **only** trust anchor of every cURL easy handle: it
 * decorates Guzzle's `CurlFactory` and points `CURLOPT_CAPATH` at the CA file itself. @internal
 *
 * ⚠️ Why: Guzzle maps `'verify' => <file>` to `CURLOPT_CAINFO` alone, which does not clear a libcurl's compiled-in CA
 * directory — measured 2026-12-21 (Debian libcurl 8.14.1, OpenSSL 3.5.10): CAINFO = a private CA still reached a public
 * site through `CAPATH=/etc/ssl/certs`; with CAPATH = the CA file itself, OpenSSL's hashed-directory lookup finds nothing
 * there, so the handshake fails (cURL error 60) and only CAINFO trusts. `null` is unusable (PHP passes `""` — measured:
 * "error setting certificate path"), and CAPATH in the `'curl'` request option makes Guzzle trigger a deprecation — so it
 * is set here. A libcurl that refuses the option fails the request rather than silently trusting its defaults.
 */
final class CaOnlyCurlFactory implements CurlFactoryInterface
{
    /**
     * @param non-empty-string $caFile
     */
    public function __construct(
        private readonly CurlFactoryInterface $inner,
        private readonly string $caFile,
    ) {}

    /**
     * @param array<mixed> $options
     */
    public function create(RequestInterface $request, array $options): EasyHandle
    {
        $easy = $this->inner->create($request, $options);
        // 핸들은 풀에서 재사용된다(`curl_reset` 뒤) — 만들 때마다 다시 건다. PHP 8 의 핸들은 언제나 CurlHandle 이다.
        $handle = $easy->handle;
        if (!$handle instanceof \CurlHandle || !\curl_setopt($handle, \CURLOPT_CAPATH, $this->caFile)) {
            // 이 libcurl(TLS 백엔드)이 CAPATH 를 못 받는다 — 기본 신뢰 목록이 남을 수 있으니 보내지 않는다(검증되지 않은 갈래).
            $this->inner->release($easy);

            throw new \RuntimeException('tlsCaFile cannot replace the default trust list: this libcurl refuses CURLOPT_CAPATH');
        }

        return $easy;
    }

    public function release(EasyHandle $easy): void
    {
        $this->inner->release($easy);
    }
}
