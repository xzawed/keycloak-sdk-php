<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use Fschmtt\Keycloak\Http\Criteria;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Admin\AdminClient;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * admin 서버 버전 — 파사드는 fschmtt 에 버전을 고정해 주고(`KeycloakConfig::$adminServerVersion`) `GET /admin/serverinfo` 를
 * 부르지 않는다.
 *
 * ⚠️ 전에는 fschmtt 가 첫 자원 호출 앞에서 그 엔드포인트로 버전을 감지했다. Keycloak 26.4 부터 그 응답은 manage-realm 이 없는
 * 계정에 `systemInfo` 를 숨기고, 그러면 감지가 `VersionDetectionException` 으로 실패해 **모든** admin 호출이 실패했다 —
 * 최소 권한(manage-users 만) 서비스 계정으로는 PHP admin 을 쓸 수 없었다(실측 KC 26.6: manage-users 만 → 실패,
 * 같은 계정에 realm-admin → 성공). 여기 가짜 서버의 serverinfo 는 그 실서버처럼 `systemInfo` 없는 200 을 답한다.
 */
final class AdminServerVersionTest extends TestCase
{
    private const SETTLE = '/__settle__';
    private const PROXY_ENV = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'];

    private static string $dir = '';
    private static int $port = 0;
    private static string $nonce = '';
    /** @var resource|null */
    private static $proc = null;
    /** @var array<string, string|false> */
    private array $proxyEnv = [];

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "빈 포트를 못 얻었다: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'asv-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::route();
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, __DIR__ . '/../Fixtures/admin-body-server.php', (string) self::$port, self::$dir],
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
        self::route();
    }

    protected function tearDown(): void
    {
        foreach ($this->proxyEnv as $name => $value) {
            putenv($value === false ? $name : "$name=$value");
        }
        $this->proxyEnv = [];
    }

    /** serverinfo 는 최소 권한 계정이 받는 모양(`systemInfo` 없음), 사용자 목록은 빈 배열. */
    private static function route(): void
    {
        self::$nonce = bin2hex(random_bytes(6));
        // 가짜 서버는 Content-Type: application/json 을 늘 단다 — 여기서 또 달면 두 줄이 되어 SDK 가 거부한다.
        $routes = [
            'GET /admin/serverinfo' => ['status' => 200, 'head' => '{}'],
            'GET /admin/realms/r/users' => ['status' => 200, 'head' => '[]'],
        ];
        file_put_contents(self::$dir . '/state.json', json_encode(['nonce' => self::$nonce, 'routes' => $routes], JSON_THROW_ON_ERROR));
        @unlink(self::$dir . '/sent.log');
    }

    /**
     * 이 nonce 로 서버가 받은 요청의 경로 — SETTLE 요청의 기록이 보일 때까지 기다린다(`AdminPathSegmentTest::received` 와 같은 이유).
     *
     * @return list<string>
     */
    private static function receivedPaths(): array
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
                $path = is_string($r['path'] ?? null) ? $r['path'] : '?';
                if ($path === self::SETTLE) {
                    $settled = true;
                    continue;
                }
                $out[] = $path;
            }
            if ($settled) {
                return $out;
            }
            usleep(20_000);
        }
        self::fail('SETTLE 의 기록이 10 초 안에 오지 않았다');
    }

    private static function config(?string $version = null): KeycloakConfig
    {
        $url = 'http://127.0.0.1:' . self::$port;

        return $version === null
            ? new KeycloakConfig($url, 'r', 'c', 'asv-client-secret')
            : new KeycloakConfig($url, 'r', 'c', 'asv-client-secret', adminServerVersion: $version);
    }

    public function testLeastPrivilegeAccountReadsWithoutServerInfo(): void
    {
        $users = (new AdminClient(self::config()))->users()->search(new Criteria(['username' => 'bob']));

        self::assertCount(0, $users);
        self::assertNotContains('/admin/serverinfo', self::receivedPaths(), 'serverinfo 로 버전을 감지하면 최소 권한 계정은 실패한다');
    }

    public function testDefaultAdminServerVersionIsTheVerifiedServerLine(): void
    {
        self::assertSame('26.6.0', self::config()->adminServerVersion);
        self::assertSame('26.6.0', (new AdminClient(self::config()))->raw()->getVersion());
    }

    public function testConfiguredAdminServerVersionReachesTheAdminClient(): void
    {
        $admin = new AdminClient(self::config('25.0.6'));

        self::assertSame('25.0.6', $admin->raw()->getVersion());
        self::assertNotContains('/admin/serverinfo', self::receivedPaths());
    }

    /** @return iterable<string, array{string}> */
    public static function malformedVersions(): iterable
    {
        yield 'empty' => [''];
        yield 'two parts' => ['26.6'];
        yield 'prefix' => ['v26.6.0'];
        yield 'suffix' => ['26.6.0-SNAPSHOT'];
        yield 'trailing newline' => ["26.6.0\n"];
        yield 'letters' => ['latest'];
    }

    #[DataProvider('malformedVersions')]
    public function testMalformedAdminServerVersionFailsConfig(string $version): void
    {
        $this->expectException(KeycloakConfigError::class);
        $this->expectExceptionMessage('adminServerVersion must be x.y.z');

        self::config($version);
    }
}
