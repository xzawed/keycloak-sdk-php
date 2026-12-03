<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * The configured read timeout reaches the JWKS fetch (registry configured-timeout-not-propagated).
 *
 * `KeycloakClient::create()` hands the one Guzzle client built from `HttpOptions::guzzle($config)` — `timeout` = readTimeout —
 * to `JwksStore`. `HttpOptionsTest` pins the option array but not that hand-over: before this test the unit suite stayed green
 * with the JWKS store given a client without a timeout (scripts/probe.sh SILENT, 2026-12-04). Measured through
 * `KeycloakClient::create()->auth()->validate()` against `Fixtures/jwks-silent-router.php` (2026-12-04): 1,031 ms as wired;
 * with the hand-over dropped (`timeout` 0 for the JWKS client only) 10,027 ms — the router's 10 s hold.
 */
final class JwksReadTimeoutTest extends TestCase
{
    /** @var resource|null */
    private $proc = null;
    private int $port = 0;

    protected function setUp(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "no free port: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        $this->port = (int) substr($name, (int) strrpos($name, ':') + 1);
        $null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . $this->port, __DIR__ . '/Fixtures/jwks-silent-router.php'],
            [0 => ['pipe', 'r'], 1 => ['file', $null, 'a'], 2 => ['file', $null, 'a']],
            $pipes,
        );
        self::assertIsResource($proc, 'the fake IdP process did not start');
        $this->proc = $proc;
        // ⚠️ A fatal error or exit skips tearDown — do not leave `php -S` behind holding the port (TokenResponseCapTest does the same).
        register_shutdown_function(function (): void {
            $this->stopIdp();
        });
        for ($i = 0; $i < 500; $i++) {   // wait for it to listen — no time is spent inside the measured call
            $c = @fsockopen('127.0.0.1', $this->port, $en, $es, 0.2);
            if ($c !== false) {
                fclose($c);

                return;
            }
            usleep(20_000);
        }
        self::fail('the fake IdP did not start listening');
    }

    protected function tearDown(): void
    {
        $this->stopIdp();
    }

    private function stopIdp(): void
    {
        if ($this->proc !== null) {
            proc_terminate($this->proc);   // ends the router mid-hold, which releases the held connection
            proc_close($this->proc);
            $this->proc = null;
        }
    }

    public function testConfiguredReadTimeoutReachesJwksFetch(): void
    {
        $url = 'http://127.0.0.1:' . $this->port;
        $b64 = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        // A well-formed RS256 header with a kid gets the validator as far as loading the key set; the signature is never reached.
        $token = $b64('{"alg":"RS256","kid":"k1","typ":"JWT"}') . '.'
            . $b64('{"sub":"u","iss":"' . $url . '/realms/r","aud":"c","typ":"Bearer","exp":' . (time() + 300) . '}') . '.'
            . $b64('not-a-signature');
        $client = KeycloakClient::create(new KeycloakConfig($url, 'r', 'c', 's', readTimeout: 1.0));

        $thrown = null;
        $start = hrtime(true);
        try {
            $client->auth()->validate($token);
        } catch (\Throwable $e) {
            $thrown = $e;
        }
        $ms = (hrtime(true) - $start) / 1e6;

        // Every library default lies outside [800, 4000] ms (Guzzle curl: no total timeout · stream: default_socket_timeout
        // 60 s — only the router's 10 s hold ends the call), so a dropped hand-over fails here.
        self::assertInstanceOf(KeycloakTransportError::class, $thrown, sprintf('validate must fail with the lane error (%.0f ms)', $ms));
        self::assertGreaterThanOrEqual(800, $ms, sprintf('failed before the configured 1 s read timeout: %.0f ms', $ms));
        self::assertLessThanOrEqual(4000, $ms, sprintf('the configured 1 s read timeout did not end the JWKS fetch: %.0f ms', $ms));
    }
}
