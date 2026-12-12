<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\CurlVersion;
use GuzzleHttp\Handler\StreamHandler;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Utils as GuzzleUtils;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\ClientCredentialsTokenProvider;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;
use Xzawed\Keycloak\Token\TokenSet;

/**
 * The realm's issuer and every OIDC URL use the segment Keycloak itself puts after `/realms/` in `iss` (measured against
 * Keycloak 26.6): the realm name's UTF-8 bytes, `A-Z a-z 0-9 - . _ ~ '` kept, every other byte an uppercase `%XX`. Before,
 * the raw realm went in — every token of such a realm failed the issuer check, and Guzzle folded `%2e%2e` in the token URL
 * to `/protocol/openid-connect/token`.
 *
 * The wire rows compare the request line's target **as received** (`Fixtures/admin-body-server.php` `target` — neither
 * decoded nor normalised); decoding it would hide exactly this defect. The league lane (`AuthClient` — upstream builds the
 * token · authorization · logout URLs itself) and the PSR-18 lane (`ClientCredentialsTokenProvider`) both run, on curl and on
 * the stream handler.
 */
final class RealmIssuerSegmentTest extends TestCase
{
    private const SERVER = 'https://kc.example';

    /** 서버가 이 경로의 요청을 받았다면 그 앞의 요청은 전부 기록됐다 (`AdminPathSegmentTest::SETTLE`). */
    private const SETTLE = '/__settle';

    /** 프록시 환경변수 — 있으면 요청이 이 서버로 곧장 가지 않는다. 시험마다 비우고 되돌린다. */
    private const PROXY_ENV = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'];

    private static string $dir = '';
    private static int $port = 0;
    private static string $nonce = '';
    /** @var resource|null */
    private static $proc = null;
    /** @var array{0: \ReflectionProperty, 1: mixed}|null */
    private ?array $curlInfo = null;
    /** @var array<string, string|false> */
    private array $proxyEnv = [];

    /**
     * realm → the segment after `{server}/realms/`. é · 😀 · TAB are built from bytes (typed escapes get decoded by tools).
     *
     * @return array<string, array{string, string}>
     */
    public static function realmIssuerSegmentRows(): array
    {
        return [
            'x.y' => ['x.y', 'x.y'],
            'my realm' => ['my realm', 'my%20realm'],
            'r~é' => ["r~\xC3\xA9", 'r~%C3%A9'],
            "s'" => ["s'", "s'"],
            '%2e%2e' => ['%2e%2e', '%252e%252e'],
            'a/b' => ['a/b', 'a%2Fb'],
            'e😀' => ["e\xF0\x9F\x98\x80", 'e%F0%9F%98%80'],
            't<TAB>x' => ["t\tx", 't%09x'],
        ];
    }

    #[DataProvider('realmIssuerSegmentRows')]
    public function testRealmIssuerSegmentInEveryOidcEndpoint(string $realm, string $segment): void
    {
        $e = new OidcEndpoints(new KeycloakConfig(serverUrl: self::SERVER, realm: $realm, clientId: 'c'));
        $issuer = self::SERVER . '/realms/' . $segment;

        self::assertSame(
            [
                'issuer' => $issuer,
                'token' => "$issuer/protocol/openid-connect/token",
                'authorization' => "$issuer/protocol/openid-connect/auth",
                'introspection' => "$issuer/protocol/openid-connect/token/introspect",
                'endSession' => "$issuer/protocol/openid-connect/logout",
                'jwks' => "$issuer/protocol/openid-connect/certs",
            ],
            [
                'issuer' => $e->issuer(),
                'token' => $e->token(),
                'authorization' => $e->authorization(),
                'introspection' => $e->introspection(),
                'endSession' => $e->endSession(),
                'jwks' => $e->jwks(),
            ],
        );
    }

    /** upstream(stevenmaguire)이 스스로 만드는 인가 · 로그아웃 URL 도 같은 issuer 에 매달린다. */
    #[DataProvider('realmIssuerSegmentRows')]
    public function testRealmIssuerSegmentInTheLeagueAuthorizationAndLogoutUrls(string $realm, string $segment): void
    {
        $cfg = new KeycloakConfig(serverUrl: self::SERVER, realm: $realm, clientId: 'c', clientSecret: 's', redirectUri: 'https://app.example/cb');
        $auth = KeycloakClient::create($cfg)->auth();
        $issuer = self::SERVER . '/realms/' . $segment;

        $authorization = $auth->createAuthorizationRequest()->url;
        $logout = $auth->logoutUrl(new TokenSet(accessToken: 'a', idToken: 'i'));

        self::assertSame(
            ['authorization' => "$issuer/protocol/openid-connect/auth?", 'logout' => "$issuer/protocol/openid-connect/logout?"],
            ['authorization' => substr($authorization, 0, (int) strpos($authorization, '?') + 1), 'logout' => substr($logout, 0, (int) strpos($logout, '?') + 1)],
        );
    }

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "빈 포트를 못 얻었다: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ris-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::route();
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, __DIR__ . '/Fixtures/admin-body-server.php', (string) self::$port, self::$dir],
            [0 => ['pipe', 'r'], 1 => ['file', self::$dir . '/server.out', 'a'], 2 => ['file', self::$dir . '/server.err', 'a']],
            $pipes,
        );
        self::assertIsResource($proc, '가짜 Keycloak 프로세스를 못 띄웠다');
        self::$proc = $proc;
        // ⚠️ A fatal error or exit skips tearDownAfterClass — do not leave the server holding the port (AdminPathSegmentTest).
        register_shutdown_function(static function (): void {
            self::stopServer();
        });
        for ($i = 0; $i < 500; $i++) {
            $c = @fsockopen('127.0.0.1', self::$port, $en, $es, 0.2);
            if ($c !== false) {
                fclose($c);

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

    private static function stopServer(): void
    {
        if (self::$proc !== null) {
            proc_terminate(self::$proc);
            proc_close(self::$proc);
            self::$proc = null;
        }
        foreach (['state.json', 'sent.log', 'server.out', 'server.err'] as $f) {
            @unlink(self::$dir . '/' . $f);
        }
        @rmdir(self::$dir);
    }

    protected function setUp(): void
    {
        foreach (self::PROXY_ENV as $name) {
            $this->proxyEnv[$name] = getenv($name);
            putenv($name);
        }
    }

    protected function tearDown(): void
    {
        if ($this->curlInfo !== null) {
            [$property, $before] = $this->curlInfo;
            $property->setValue(null, $before);
            $this->curlInfo = null;
        }
        foreach ($this->proxyEnv as $name => $value) {
            putenv($value === false ? $name : "$name=$value");
        }
        $this->proxyEnv = [];
        gc_collect_cycles();
    }

    /** 기록을 비우고 새 nonce 를 둔다 — 경로는 서버의 기본 답(토큰 경로는 쓸 수 있는 토큰, 그 밖은 404)이다. */
    private static function route(): void
    {
        self::$nonce = bin2hex(random_bytes(6));
        file_put_contents(self::$dir . '/state.json', json_encode(['nonce' => self::$nonce, 'routes' => new \stdClass()], JSON_THROW_ON_ERROR));
        @unlink(self::$dir . '/sent.log');
    }

    /**
     * 이 nonce 로 서버가 받은 요청 — `METHOD 원래 대상` 을 받은 차례대로 (`AdminPathSegmentTest::received` 와 같다: SETTLE 의 기록이
     * 보이면 앞의 요청은 전부 기록됐다).
     *
     * @return list<string>
     */
    private static function received(): array
    {
        $c = fsockopen('127.0.0.1', self::$port, $en, $es, 5);
        self::assertNotFalse($c, "가짜 Keycloak 에 닿지 못했다: $es");
        stream_set_timeout($c, 10);
        fwrite($c, 'GET ' . self::SETTLE . " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream_get_contents($c);
        fclose($c);
        for ($i = 0; $i < 500; $i++) {
            $out = [];
            $settled = false;
            $lines = @file(self::$dir . '/sent.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines === false ? [] : $lines as $line) {
                $r = json_decode($line, true);
                if (!is_array($r) || ($r['nonce'] ?? null) !== self::$nonce) {
                    continue;
                }
                if (($r['path'] ?? null) === self::SETTLE) {
                    $settled = true;
                    continue;
                }
                $method = is_string($r['method'] ?? null) ? $r['method'] : '?';
                $out[] = $method . ' ' . (is_string($r['target'] ?? null) ? $r['target'] : '(no target)');
            }
            if ($settled) {
                return $out;
            }
            usleep(20_000);
        }
        self::fail('SETTLE 의 기록이 10 초 안에 오지 않았다');
    }

    /** `AdminPathSegmentTest::useTransport` 와 같다 — 클라이언트를 만들기 전에 부른다. */
    private function useTransport(string $transport): void
    {
        if ($transport === 'stream') {
            $property = new \ReflectionProperty(CurlVersion::class, 'versionInfo');
            $this->curlInfo = [$property, $property->getValue()];
            $property->setValue(null, false);
        }
        $chosen = GuzzleUtils::chooseHandler();
        if ($transport === 'stream') {
            self::assertInstanceOf(StreamHandler::class, $chosen, 'ext-curl 없는 설치를 흉내 내지 못했다');
        } else {
            self::assertNotInstanceOf(StreamHandler::class, $chosen, 'curl 칸인데 Guzzle 이 StreamHandler 를 골랐다');
        }
    }

    private static function config(string $realm): KeycloakConfig
    {
        return new KeycloakConfig('http://127.0.0.1:' . self::$port, $realm, 'c', 'ris-client-secret', readTimeout: 10.0);
    }

    /** 호출 하나의 결과 — `ok`, 또는 예외의 클래스 · 메시지. */
    private static function outcome(\Closure $call): string
    {
        try {
            $call();

            return 'ok';
        } catch (\Throwable $e) {
            return $e::class . ': ' . $e->getMessage();
        }
    }

    /** @return array<string, array{string, string, string, string}> 레인 × realm × 전송 */
    public static function realmIssuerSegmentTokenRows(): array
    {
        $rows = [];
        foreach (['league', 'provider'] as $lane) {
            foreach (['my realm' => 'my%20realm', '%2e%2e' => '%252e%252e'] as $realm => $segment) {
                foreach (['curl', 'stream'] as $transport) {
                    $rows["$lane · $realm" . ($transport === 'curl' ? '' : ' · stream')] = [$lane, $realm, $segment, $transport];
                }
            }
        }

        return $rows;
    }

    /** client_credentials 토큰 요청 하나가 그 realm 의 인코딩된 issuer 아래 토큰 경로로 간다 — 서버는 그 경로에만 토큰을 준다. */
    #[DataProvider('realmIssuerSegmentTokenRows')]
    public function testRealmIssuerSegmentOnTheTokenRequestWire(string $lane, string $realm, string $segment, string $transport): void
    {
        $this->useTransport($transport);
        $cfg = self::config($realm);
        self::route();

        $outcome = self::outcome($lane === 'league'
            ? static fn () => KeycloakClient::create($cfg)->auth()->clientCredentialsToken()
            : static function () use ($cfg): void {
                $f = new HttpFactory();
                (new ClientCredentialsTokenProvider($cfg, new OidcEndpoints($cfg), new GuzzleClient(['allow_redirects' => false]), $f, $f))->getToken();
            });

        self::assertSame(
            ['requests' => ["POST /realms/$segment/protocol/openid-connect/token"], 'outcome' => 'ok'],
            ['requests' => self::received(), 'outcome' => $outcome],
            "$lane('$realm') [$transport]",
        );
    }

    /** @return array<string, array{string}> */
    public static function transports(): array
    {
        return ['curl' => ['curl'], 'stream' => ['stream']];
    }

    /**
     * JWKS 가져오기도 같은 issuer 아래다 — kid 가 있는 RS256 토큰 하나가 가져오기를 부른다(서버는 404 라 검증은 실패한다 — 재는 것은
     * 요청 대상이다). introspection · 백채널 로그아웃도 같이 잰다.
     */
    #[DataProvider('transports')]
    public function testRealmIssuerSegmentOnTheJwksIntrospectionAndLogoutWire(string $transport): void
    {
        $this->useTransport($transport);
        $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
        $token = $b64('{"alg":"RS256","typ":"JWT","kid":"k1"}') . '.' . $b64((string) json_encode(['exp' => time() + 300, 'sub' => 's'])) . '.' . str_repeat('A', 43);
        $cfg = self::config('my realm');
        $jwks = new JwksStore((new OidcEndpoints($cfg))->jwks(), new GuzzleClient(['allow_redirects' => false]), new HttpFactory());
        $validator = new JwtValidator($cfg, new OidcEndpoints($cfg), $jwks);
        self::route();

        self::outcome(static fn () => $validator->validate($token));
        self::outcome(static fn () => KeycloakClient::create($cfg)->auth()->introspect($token));
        self::outcome(static fn () => KeycloakClient::create($cfg)->auth()->logout('rt'));

        self::assertSame(
            [
                'GET /realms/my%20realm/protocol/openid-connect/certs',
                'POST /realms/my%20realm/protocol/openid-connect/token/introspect',
                'POST /realms/my%20realm/protocol/openid-connect/logout',
            ],
            self::received(),
            "[$transport]",
        );
    }
}
