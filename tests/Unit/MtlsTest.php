<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\CurlFactory;
use GuzzleHttp\Handler\CurlFactoryInterface;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\Handler\CurlMultiHandler;
use GuzzleHttp\Handler\EasyHandle;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\Exception\TokenValidationError;
use Xzawed\Keycloak\Http\HttpOptions;
use Xzawed\Keycloak\Internal\CaOnlyCurlFactory;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * TLS trust anchor + client identity (mTLS) — `tlsCaFile` · `tlsClientCert` · `tlsClientKey`.
 *
 * A local HTTPS IdP (`Fixtures/mtls-server.php`) that **requires** a client certificate from the test CA serves the three
 * lanes — the token grant (league provider), the JWKS fetch and admin (fschmtt's own client-credentials grant, then the
 * REST call). Per lane: CA + identity → succeeds and the server saw the client certificate; unset → fails on the
 * untrusted server certificate (today's behaviour, a control); CA without an identity → fails at the handshake. Neither
 * failure reaches the request handler.
 */
final class MtlsTest extends TestCase
{
    private const CLIENT_CN = 'keycloaksdk-test-client';
    private const TOKEN = '/realms/r/protocol/openid-connect/token';
    private const CERTS = '/realms/r/protocol/openid-connect/certs';

    private static int $port = 0;
    private static string $dir = '';
    /** @var resource|null */
    private static $proc = null;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'mtls-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        foreach (['server-key.pem', 'client-key.pem'] as $name) {
            $pem = (string) file_get_contents(self::fixture($name));
            file_put_contents(self::$dir . '/' . $name, str_replace('TESTING KEY', 'PRIVATE KEY', $pem));
        }
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "빈 포트를 못 얻었다: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, __DIR__ . '/Fixtures/mtls-server.php', (string) self::$port, self::$dir . '/server-key.pem', self::$dir . '/server.log'],
            [0 => ['pipe', 'r'], 1 => ['file', self::$dir . '/server.out', 'a'], 2 => ['file', self::$dir . '/server.err', 'a']],
            $pipes,
        );
        self::assertIsResource($proc, '가짜 Keycloak 프로세스를 못 띄웠다');
        self::$proc = $proc;
        register_shutdown_function(static function (): void {
            self::stopServer();
        });
        for ($i = 0; $i < 500; $i++) {
            $c = @fsockopen('127.0.0.1', self::$port, $en, $es, 0.2);
            if ($c !== false) {
                fclose($c); // 핸드셰이크 없이 닫은 이 연결은 서버 기록에 FAIL 한 줄을 남긴다 — 시험마다 기록을 비운다
                usleep(100_000);

                return;
            }
            usleep(20_000);
        }
        self::fail('가짜 Keycloak 이 뜨지 않았다');
    }

    public static function tearDownAfterClass(): void
    {
        self::stopServer();
    }

    protected function setUp(): void
    {
        file_put_contents(self::$dir . '/server.log', '');
    }

    private static function stopServer(): void
    {
        if (self::$proc !== null) {
            proc_terminate(self::$proc);
            proc_close(self::$proc);
            self::$proc = null;
        }
        foreach (['server.log', 'server.out', 'server.err', 'server-key.pem', 'client-key.pem', 'combined.pem', 'junk.pem'] as $f) {
            @unlink(self::$dir . '/' . $f);
        }
        @rmdir(self::$dir);
    }

    /** @return non-empty-string */
    private static function fixture(string $name): string
    {
        return __DIR__ . '/Fixtures/tls/' . $name;
    }

    /** @return list<string> */
    private static function log(): array
    {
        $lines = file(self::$dir . '/server.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

        return $lines === false ? [] : $lines;
    }

    /** @return list<string> */
    private static function hits(): array
    {
        return array_values(array_filter(self::log(), static fn (string $l): bool => str_starts_with($l, 'HIT ')));
    }

    /** The client can see its failure before the server process logs its side — wait a moment. */
    private static function failureSeen(string $needle = ''): bool
    {
        for ($i = 0; $i < 150; $i++) {
            foreach (self::log() as $line) {
                if (str_starts_with($line, 'FAIL ') && str_contains($line, $needle)) {
                    return true;
                }
            }
            usleep(20_000);
        }

        return false;
    }

    private static function config(string $setting): KeycloakConfig
    {
        $ca = \in_array($setting, ['ca+identity', 'ca only'], true) ? self::fixture('ca.pem') : null;
        $identity = $setting === 'ca+identity';

        return new KeycloakConfig(
            serverUrl: 'https://127.0.0.1:' . self::$port,
            realm: 'r',
            clientId: 'c',
            clientSecret: 's',
            readTimeout: 5.0,
            tlsCaFile: $ca,
            tlsClientCert: $identity ? self::fixture('client.pem') : null,
            tlsClientKey: $identity ? self::$dir . '/client-key.pem' : null,
        );
    }

    private static function unresolvableToken(): string
    {
        $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');

        return $b64('{"alg":"RS256","typ":"JWT","kid":"k1"}') . '.' . $b64('{"sub":"s"}') . '.c2ln';
    }

    private static function call(string $lane, string $setting): void
    {
        $client = KeycloakClient::create(self::config($setting));
        match ($lane) {
            'token' => $client->auth()->clientCredentialsToken(),
            'jwks' => $client->auth()->validate(self::unresolvableToken()),
            default => $client->admin()->users()->search(),
        };
    }

    /** @return array<string, array{string, list<string>}> */
    public static function lanes(): array
    {
        $cn = ' ' . self::CLIENT_CN;

        return [
            'token' => ['token', ['HIT POST ' . self::TOKEN . $cn]],
            // The cold load, then the one forced refetch the unknown kid earns (rate limit: one per window).
            'jwks' => ['jwks', ['HIT GET ' . self::CERTS . $cn, 'HIT GET ' . self::CERTS . $cn]],
            'admin' => ['admin', ['HIT POST ' . self::TOKEN . $cn, 'HIT GET /admin/realms/r/users' . $cn]],
        ];
    }

    /** @param list<string> $expected */
    #[DataProvider('lanes')]
    public function testMtlsCaAndIdentitySucceedsAndPresentsTheClientCertificate(string $lane, array $expected): void
    {
        if ($lane === 'jwks') {
            // Fetched, then refused for the unknown kid — a failed fetch is a KeycloakTransportError (not caught here).
            try {
                self::call($lane, 'ca+identity');
                self::fail('an unresolvable kid validated');
            } catch (TokenValidationError $e) {
                self::assertSame('unknown kid', $e->getMessage());
            }
        } else {
            self::call($lane, 'ca+identity');
        }
        self::assertSame($expected, self::hits());
    }

    /** @return array<string, array{string}> */
    public static function laneNames(): array
    {
        return ['token' => ['token'], 'jwks' => ['jwks'], 'admin' => ['admin']];
    }

    /** The server's own refusal of a handshake without a client certificate (PHP's verify_peer check). */
    private const NO_PEER_CERT = 'Could not get peer certificate';

    #[DataProvider('laneNames')]
    public function testMtlsUnsetFailsOnTheUntrustedServerCertificate(string $lane): void
    {
        try {
            self::call($lane, 'unset');
            self::fail('an untrusted server certificate was accepted');
        } catch (KeycloakTransportError $e) {
            // The client refused the server certificate (cURL 60). The server's side is not a discriminator here:
            // measured, curl 8.23 finishes the handshake before it checks the verify result, so the server may log
            // the missing client certificate too.
            self::assertStringContainsString('cURL error 60', (string) $e->getPrevious()?->getMessage());
        }
        self::assertSame([], self::hits());
        self::assertTrue(self::failureSeen(), implode("\n", self::log()));
    }

    #[DataProvider('laneNames')]
    public function testMtlsCaWithoutIdentityFailsAtTheHandshake(string $lane): void
    {
        try {
            self::call($lane, 'ca only');
            self::fail('the handshake succeeded without a client certificate');
        } catch (KeycloakTransportError) {
        }
        self::assertSame([], self::hits());
        self::assertTrue(self::failureSeen(self::NO_PEER_CERT), implode("\n", self::log()));
    }

    public function testMtlsGuzzleOptionsCarryTheTlsSettings(): void
    {
        $options = HttpOptions::guzzle(self::config('ca+identity'));
        self::assertSame(self::fixture('ca.pem'), $options['verify']);
        self::assertSame(self::fixture('client.pem'), $options['cert']);
        self::assertSame(self::$dir . '/client-key.pem', $options['ssl_key']);

        $unset = HttpOptions::guzzle(self::config('unset'));
        self::assertTrue($unset['verify']);
        self::assertArrayNotHasKey('cert', $unset);
        self::assertArrayNotHasKey('ssl_key', $unset);
    }

    /** @return array<string, array{string}> */
    public static function curlLanes(): array
    {
        // 동기 요청은 CurlHandler, 비동기는 CurlMultiHandler 가 보낸다(`Proxy::wrapSync`) — 둘 다 따로 핸들 팩토리를 갖는다.
        return ['sync (CurlHandler)' => ['sync'], 'async (CurlMultiHandler)' => ['async']];
    }

    /** The libcurl verbose log of one GET through the SDK's stack — it names the CA file and CA path the handshake used. */
    private static function verboseHandshake(KeycloakConfig $config, string $lane, ?HandlerStack $stack = null): string
    {
        $http = new GuzzleClient(['handler' => $stack ?? HttpOptions::stack($config)] + HttpOptions::guzzle($config));
        $log = fopen('php://temp', 'w+b');
        self::assertIsResource($log);
        $url = 'https://127.0.0.1:' . self::$port . '/admin/realms/r/users';
        if ($lane === 'sync') {
            $http->request('GET', $url, ['debug' => $log]);
        } else {
            $http->requestAsync('GET', $url, ['debug' => $log])->wait();
        }
        rewind($log);
        $verbose = (string) stream_get_contents($log);
        fclose($log);

        return $verbose;
    }

    /**
     * The configured CA replaces the default trust list: `CURLOPT_CAINFO` alone does not clear libcurl's compiled-in CA
     * directory (`CURLOPT_CAPATH` — Debian's libcurl trusts `/etc/ssl/certs` through it), so every easy handle points
     * CAPATH at the CA file itself, where OpenSSL's hashed-directory lookup finds nothing.
     */
    #[DataProvider('curlLanes')]
    public function testMtlsCaFileReplacesTheDefaultCaDirectoryOnEveryCurlHandle(string $lane): void
    {
        $verbose = self::verboseHandshake(self::config('ca+identity'), $lane);
        self::assertStringContainsString('CAfile: ' . self::fixture('ca.pem'), $verbose);
        self::assertStringContainsString('CApath: ' . self::fixture('ca.pem'), $verbose);
        self::assertSame(['HIT GET /admin/realms/r/users ' . self::CLIENT_CN], self::hits());
    }

    /**
     * The value read back is not a constant of the test: the same request through Guzzle's default stack does not name
     * the CA file as its CA path (this libcurl logs no `CApath:` line at all when none is set).
     */
    #[DataProvider('curlLanes')]
    public function testMtlsCaFileControlGuzzleDefaultStackKeepsTheDefaultCaPath(string $lane): void
    {
        $verbose = self::verboseHandshake(self::config('ca+identity'), $lane, HandlerStack::create());
        self::assertStringContainsString('CAfile: ' . self::fixture('ca.pem'), $verbose);
        self::assertStringNotContainsString('CApath: ' . self::fixture('ca.pem'), $verbose);
    }

    /**
     * A structural fingerprint of a Guzzle handler: Proxy closures by their captured handler names, curl handlers by
     * their handle factory (and its pool size), anything else by class.
     */
    private static function shape(mixed $handler): mixed
    {
        if ($handler instanceof \Closure) {
            $out = [];
            foreach ((new \ReflectionFunction($handler))->getStaticVariables() as $name => $value) {
                if (\is_object($value)) {
                    $out[$name] = self::shape($value);
                }
            }

            return $out;
        }
        if ($handler instanceof CurlHandler || $handler instanceof CurlMultiHandler) {
            return [$handler::class => self::shape((new \ReflectionProperty($handler, 'factory'))->getValue($handler))];
        }
        if ($handler instanceof CurlFactory) {
            return CurlFactory::class . '(' . var_export((new \ReflectionProperty($handler, 'maxHandles'))->getValue($handler), true) . ')';
        }
        if ($handler instanceof CaOnlyCurlFactory) {
            return [CaOnlyCurlFactory::class => self::shape((new \ReflectionProperty($handler, 'inner'))->getValue($handler))];
        }

        return \is_object($handler) ? $handler::class : get_debug_type($handler);
    }

    private static function handlerOf(HandlerStack $stack): mixed
    {
        return (new \ReflectionProperty($stack, 'handler'))->getValue($stack);
    }

    /** @return list<string|null> */
    private static function middlewareNames(HandlerStack $stack): array
    {
        /** @var list<array{mixed, string|null}> $entries */
        $entries = (new \ReflectionProperty($stack, 'stack'))->getValue($stack);

        return array_map(static fn (array $e): ?string => $e[1], $entries);
    }

    public function testMtlsStackWithoutCaFileIsGuzzlesDefaultHandler(): void
    {
        $unset = HttpOptions::stack(self::config('unset'));
        $default = HandlerStack::create();
        self::assertSame(self::shape(self::handlerOf($default)), self::shape(self::handlerOf($unset)));
        self::assertSame([...self::middlewareNames($default), 'post_fresh_connect'], self::middlewareNames($unset));
    }

    /** A default-handler shape with every `CurlFactory(n)` wrapped in `CaOnlyCurlFactory`; `$count` = factories wrapped. */
    private static function caWrapped(mixed $shape, int &$count): mixed
    {
        if (\is_array($shape)) {
            $out = [];
            foreach ($shape as $key => $value) {
                $out[$key] = self::caWrapped($value, $count);
            }

            return $out;
        }
        if (\is_string($shape) && preg_match('/^' . preg_quote(CurlFactory::class, '/') . '\(\d+\)$/', $shape) === 1) {
            $count++;

            return [CaOnlyCurlFactory::class => $shape];
        }

        return $shape;
    }

    public function testMtlsStackWithCaFileDiffersFromTheDefaultOnlyInTheHandleFactory(): void
    {
        $count = 0;
        $default = self::shape(self::handlerOf(HandlerStack::create()));
        $expected = self::caWrapped($default, $count);
        self::assertSame(2, $count, var_export($default, true)); // CurlMultiHandler(50) · CurlHandler(3)
        $withCa = HttpOptions::stack(self::config('ca only'));
        self::assertSame($expected, self::shape(self::handlerOf($withCa)));
        self::assertSame(self::middlewareNames(HttpOptions::stack(self::config('unset'))), self::middlewareNames($withCa));
    }

    /** @return array<string, array{list<string>, int}> */
    public static function curlEnvironments(): array
    {
        return [
            'curl_exec disabled' => [['disable_functions=curl_exec'], 1],
            'curl_multi_exec disabled' => [['disable_functions=curl_multi_exec'], 1],
            'both disabled (stream handler only)' => [['disable_functions=curl_exec,curl_multi_exec'], 0],
            'allow_url_fopen off' => [['allow_url_fopen=0'], 2],
        ];
    }

    /**
     * The same comparison in a PHP whose curl functions or `allow_url_fopen` differ (`Fixtures/handler-shapes.php` in a
     * child process): the set case still differs from Guzzle's default only in the handle factories it wraps.
     *
     * @param list<string> $ini
     */
    #[DataProvider('curlEnvironments')]
    public function testMtlsStackWithCaFileMatchesTheDefaultInOtherCurlEnvironments(array $ini, int $factories): void
    {
        $command = [PHP_BINARY];
        foreach ($ini as $setting) {
            $command[] = '-d';
            $command[] = $setting;
        }
        $command[] = __DIR__ . '/Fixtures/handler-shapes.php';
        $command[] = self::fixture('ca.pem');
        $pipes = [];
        $proc = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($proc);
        $out = (string) stream_get_contents($pipes[1]);
        $err = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($proc), $err);
        $shapes = json_decode($out, true, 512, \JSON_THROW_ON_ERROR);
        self::assertIsArray($shapes);

        $count = 0;
        self::assertSame(self::caWrapped($shapes['default'], $count), $shapes['set'], $out);
        self::assertSame($factories, $count, $out);
        self::assertSame($shapes['default'], $shapes['unset'], $out);
    }

    /** A recording inner factory: the decorator returns the inner handle and hands releases back to it. */
    public function testMtlsCaOnlyCurlFactoryDelegatesCreateAndRelease(): void
    {
        $spy = new class () implements CurlFactoryInterface {
            /** @var list<array{string, mixed}> */
            private array $calls = [];
            private CurlFactory $real;

            public function __construct()
            {
                $this->real = new CurlFactory(1);
            }

            /** @return list<array{string, mixed}> */
            public function calls(): array
            {
                return $this->calls;
            }

            /** @param array<mixed> $options */
            public function create(RequestInterface $request, array $options): EasyHandle
            {
                $easy = $this->real->create($request, $options);
                $this->calls[] = ['create', [$request, $options, $easy]];

                return $easy;
            }

            public function release(EasyHandle $easy): void
            {
                $this->calls[] = ['release', $easy];
                $this->real->release($easy);
            }
        };
        $factory = new CaOnlyCurlFactory($spy, self::fixture('ca.pem'));
        $request = new Request('GET', 'https://127.0.0.1:' . self::$port . '/');
        $options = ['verify' => self::fixture('ca.pem'), '_headers' => []];

        $easy = $factory->create($request, $options);
        self::assertSame([['create', [$request, $options, $easy]]], $spy->calls());

        $factory->release($easy);
        self::assertSame([['create', [$request, $options, $easy]], ['release', $easy]], $spy->calls());
        self::assertArrayNotHasKey('handle', get_object_vars($easy), 'the inner release unsets the handle');
    }

    public function testMtlsACombinedPemNeedsNoSeparateKey(): void
    {
        $combined = self::$dir . '/combined.pem';
        file_put_contents($combined, file_get_contents(self::fixture('client.pem')) . file_get_contents(self::$dir . '/client-key.pem'));
        $config = new KeycloakConfig('https://127.0.0.1:' . self::$port, 'r', 'c', 's', tlsCaFile: self::fixture('ca.pem'), tlsClientCert: $combined);
        self::assertSame($combined, $config->tlsClientCert());
        self::assertNull($config->tlsClientKey());
        self::assertArrayNotHasKey('ssl_key', HttpOptions::guzzle($config));

        KeycloakClient::create($config)->auth()->clientCredentialsToken();
        self::assertSame(['HIT POST ' . self::TOKEN . ' ' . self::CLIENT_CN], self::hits());
    }

    public function testMtlsConfigIsUnsetByDefault(): void
    {
        $config = new KeycloakConfig('https://kc.example', 'r', 'c');
        self::assertNull($config->tlsCaFile());
        self::assertNull($config->tlsClientCert());
        self::assertNull($config->tlsClientKey());
    }

    public function testMtlsConfigRefusesAKeyWithoutACertificate(): void
    {
        $this->expectException(KeycloakConfigError::class);
        $this->expectExceptionMessage('tlsClientKey requires tlsClientCert');
        new KeycloakConfig('https://kc.example', 'r', 'c', tlsClientKey: self::$dir . '/client-key.pem');
    }

    /** @return iterable<string, array{string, string}> */
    public static function unreadable(): iterable
    {
        foreach (['tlsCaFile', 'tlsClientCert', 'tlsClientKey'] as $field) {
            foreach (['missing', 'directory', 'empty string', 'nul byte'] as $kind) {
                yield "$field $kind" => [$field, $kind];
            }
        }
    }

    #[DataProvider('unreadable')]
    public function testMtlsConfigRefusesAPathThatIsNotAReadableFile(string $field, string $kind): void
    {
        $bad = match ($kind) {
            'missing' => self::$dir . '/secret-missing.pem',
            'directory' => self::$dir,
            'empty string' => '',
            default => self::fixture('ca.pem') . "\0secret",
        };
        $args = [$field => $bad];
        if ($field === 'tlsClientKey') {
            $args['tlsClientCert'] = self::fixture('client.pem');
        }
        try {
            new KeycloakConfig('https://kc.example', 'r', 'c', ...$args);
            self::fail('accepted');
        } catch (KeycloakConfigError $e) {
            self::assertSame("$field is not a readable file", $e->getMessage());
            self::assertNull($e->getPrevious());
        }
    }
}
