<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use Fschmtt\Keycloak\Representation\Client;
use Fschmtt\Keycloak\Representation\Role;
use GuzzleHttp\Handler\CurlVersion;
use GuzzleHttp\Handler\StreamHandler;
use GuzzleHttp\Utils as GuzzleUtils;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Admin\AdminClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * admin 이 스스로 받는 토큰(fschmtt 의 client_credentials 부여)과 설정한 realm 을 이름에 담는 admin REST 경로가 auth 와 같은 realm
 * 조각(`RealmSegment` — issuer 의 그 조각)을 정확히 한 번 쓴다(묶음 z2).
 *
 * ⚠️ 전에는 fschmtt 가 realm 을 경로 틀에 그대로 끼웠다 — realm `%2e%2e` 의 부여는 Guzzle 이 점 조각으로 풀어
 * `POST /protocol/openid-connect/token` 으로 접혔고 실제 Keycloak 26.6 은 404 로 답했다(admin 을 쓸 수 없었다). `my realm` 은
 * Guzzle 이 공백을 `%20` 으로 바꿔 우연히 맞았다 — 그래서 조각을 넣은 뒤에도 Guzzle 이 `%` 를 다시 인코딩하지 않는지(`my%2520realm`
 * 이면 실패) 같은 칸이 본다.
 *
 * 서버는 경로를 가린다(`"strict": true` — 토큰도 적은 그 경로에만 답한다). 비교는 서버가 받은 **요청 줄의 대상 그대로**다. 칸마다
 * 차가운 클라이언트라 부여 · serverinfo · 그 호출이 차례대로 정확히 하나씩 보인다. 실제 Guzzle 스택(curl 과 스트림 처리기 둘 다)이다.
 */
final class AdminSelfGrantRealmTest extends TestCase
{
    private const SETTLE = '/__settle';

    private const TOKEN_TAIL = '/protocol/openid-connect/token';

    /** 설정한 realm → 보내야 할 조각(auth 레인의 issuer 조각과 같다 — Keycloak 26.6 실측). */
    private const SEGMENT = [
        '%2e%2e' => '%252e%252e',
        'my realm' => 'my%20realm',
        "s'" => "s'",
    ];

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

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "빈 포트를 못 얻었다: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'asg-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::route([]);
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

    /** @param array<string, array<string, mixed>> $routes */
    private static function route(array $routes): void
    {
        self::$nonce = bin2hex(random_bytes(6));
        file_put_contents(
            self::$dir . '/state.json',
            json_encode(['nonce' => self::$nonce, 'strict' => true, 'routes' => $routes === [] ? new \stdClass() : $routes], JSON_THROW_ON_ERROR),
        );
        @unlink(self::$dir . '/sent.log');
    }

    /**
     * 이 nonce 로 서버가 받은 요청 — `METHOD 원래 대상`, 받은 차례대로(`AdminPathSegmentTest::received` 와 같은 SETTLE 방식).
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

    private static function outcome(\Closure $call): string
    {
        try {
            $call();

            return 'ok';
        } catch (\Throwable $e) {
            $cause = $e->getPrevious();

            return $e::class . ': ' . $e->getMessage() . ' (cause: ' . ($cause === null ? 'none' : $cause::class) . ')';
        }
    }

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

    /**
     * 설정한 realm 을 경로에 담는 호출 — [HTTP 메서드, realm 조각 뒤의 경로, 부르는 법]. fschmtt 에 곧장 맡기는 것(users · clients ·
     * roles · groups 의 목록, users.delete)과 이 SDK 가 Command 를 다시 내는 것(roles.update — `RenamableRoles`, clients.update —
     * `RefetchlessUpdates`) 둘 다.
     *
     * @return array<string, array{0: string, 1: string, 2: \Closure(AdminClient): mixed}>
     */
    private static function methods(): array
    {
        return [
            'users.search' => ['GET', '/users', static fn (AdminClient $a) => $a->users()->search()],
            'clients.all' => ['GET', '/clients', static fn (AdminClient $a) => $a->clients()->all()],
            'roles.all' => ['GET', '/roles', static fn (AdminClient $a) => $a->roles()->all()],
            'groups.all' => ['GET', '/groups', static fn (AdminClient $a) => $a->groups()->all()],
            'users.delete' => ['DELETE', '/users/u1', static fn (AdminClient $a) => $a->users()->delete('u1')],
            'roles.update' => ['PUT', '/roles/r1', static fn (AdminClient $a) => $a->roles()->update('r1', new Role())],
            'clients.update' => ['PUT', '/clients/c1', static fn (AdminClient $a) => $a->clients()->update('c1', new Client())],
        ];
    }

    /** @return array<string, array{string, string, string}> realm × 메서드 × 전송 */
    public static function rows(): array
    {
        $rows = [];
        foreach (array_keys(self::SEGMENT) as $realm) {
            foreach (array_keys(self::methods()) as $name) {
                foreach (['curl', 'stream'] as $transport) {
                    $rows["$realm · $name" . ($transport === 'curl' ? '' : ' · stream')] = [$realm, $name, $transport];
                }
            }
        }

        return $rows;
    }

    /**
     * 부여는 auth 레인의 토큰 URL 로(`/realms/` + 조각 + 토큰 꼬리), 그 호출은 `/admin/realms/` + 같은 조각으로 — 이중 인코딩 없이,
     * 정확히 이 셋이 이 차례로 나가고 호출은 성공한다(서버는 그 대상에만 답한다).
     */
    #[DataProvider('rows')]
    public function testAdminSelfGrantRealmUsesTheIssuerSegment(string $realm, string $name, string $transport): void
    {
        [$verb, $tail, $call] = self::methods()[$name];
        $segment = self::SEGMENT[$realm];
        $grant = '/realms/' . $segment . self::TOKEN_TAIL;
        $target = '/admin/realms/' . $segment . $tail;
        $this->useTransport($transport);
        self::route([
            "POST $grant" => ['head' => self::tokenBody()],
            "$verb $target" => $verb === 'GET' ? ['head' => '[]'] : ['status' => 204],
        ]);
        $admin = new AdminClient(new KeycloakConfig('http://127.0.0.1:' . self::$port, $realm, 'c', 'asg-client-secret'));

        $outcome = self::outcome(static fn () => $call($admin));
        $sent = self::received();

        self::assertSame(
            ['outcome' => 'ok', 'sent' => ["POST $grant", 'GET /admin/serverinfo', "$verb $target"]],
            ['outcome' => $outcome, 'sent' => $sent],
            "realm '$realm' · $name",
        );
    }

    /** 쓸 수 있는 토큰 응답 — fschmtt(lcobucci)가 JWT 로 풀 수 있는 모양(서명은 보지 않는다). */
    private static function tokenBody(): string
    {
        $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
        $jwt = $b64('{"alg":"RS256","typ":"JWT"}') . '.' . $b64((string) json_encode(['exp' => time() + 300, 'iat' => time(), 'sub' => 'svc']))
            . '.' . str_repeat('A', 43);

        return (string) json_encode(['access_token' => $jwt, 'token_type' => 'Bearer', 'expires_in' => 300]);
    }
}
