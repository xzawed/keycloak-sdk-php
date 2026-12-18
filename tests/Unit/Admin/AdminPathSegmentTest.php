<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use Fschmtt\Keycloak\Representation\Client;
use Fschmtt\Keycloak\Representation\Group;
use Fschmtt\Keycloak\Representation\Realm;
use Fschmtt\Keycloak\Representation\Role;
use Fschmtt\Keycloak\Representation\User;
use GuzzleHttp\Handler\CurlVersion;
use GuzzleHttp\Handler\StreamHandler;
use GuzzleHttp\Utils as GuzzleUtils;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Admin\AdminClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * admin 파사드가 호출자 값을 경로에 넣는 열다섯 메서드(get · update · delete × users · clients · groups · roles(이름) · realms(realm
 * 이름)) — 값 `.` · `..` 는 요청 전에 거부하고, 나머지는 한 경로 조각으로 보낸다: UTF-8 바이트 중 RFC 3986 unreserved
 * (`A-Z a-z 0-9 - . _ ~`) 밖은 전부 대문자 `%XX` (묶음 w).
 *
 * ⚠️ 전에는 fschmtt 가 값을 경로 틀에 그대로 끼우고 Guzzle 이 점 조각을 풀었다 — `users()->delete('..')` 가
 * `DELETE /admin/realms/<realm>/` 로 접혔고, 실제 Keycloak 26.6 은 그것에 204 로 답하며 **realm 을 지웠다**. `/ ? #` 도 그대로
 * 나가 `x/../..` 꼴의 값이 다른 admin 경로에 닿았다.
 *
 * 비교는 서버가 받은 **요청 줄의 대상 그대로**다(`Fixtures/admin-body-server.php` 의 `target` — 풀지도 정규화하지도 않는다). 풀어서
 * 비교하면 바로 이 결함이 숨는다. 실제 Guzzle 스택(curl 과 스트림 처리기 둘 다)이 원시 소켓 서버에 보낸다.
 *
 * 칸마다 새 클라이언트다. 거부 칸은 차가운 클라이언트라 무엇이든 나갔으면(토큰 포함) 보인다. 인코딩 칸은 토큰을 먼저 받아
 * 두고(`warm`) 기록을 비운다 — 그 호출이 낸 요청만 센다(정확히 하나).
 */
final class AdminPathSegmentTest extends TestCase
{
    private const MESSAGE = 'admin request failed: a path segment cannot be "." or ".."';

    private const REALM_PATH = '/admin/realms/r';

    /** 서버가 이 경로의 요청을 받았다면 그 앞의 요청은 전부 기록됐다 — 서버는 연결을 하나씩, 기록까지 마치고 받는다. */
    private const SETTLE = '/__settle';

    /** 값 → 보내야 할 경로 조각. 봉인된 규칙의 칸 그대로다. */
    private const ENCODED = [
        'a/b?c#d e%f' => 'a%2Fb%3Fc%23d%20e%25f',
        'é' => '%C3%A9',
        'x\..\..' => 'x%5C..%5C..',
        '.%2E' => '.%252E',
        '%2E%2E' => '%252E%252E',
        ';' => '%3B',
        '...' => '...',
        // 통제 칸 — 인코딩할 수 있는 값은 이전과 같은 바이트로 나간다(쌍 · U+FFFD · U+FFFE).
        "\xF0\x9F\x98\x80" => '%F0%9F%98%80',
        "\xEF\xBF\xBD" => '%EF%BF%BD',
        "\xEF\xBF\xBE" => '%EF%BF%BE',
    ];

    private const UNENCODABLE_MESSAGE = 'admin request failed: a path segment has no valid UTF-8 encoding';

    /**
     * 유효한 UTF-8 인코딩이 없는 바이트열 — 높은 · 낮은 짝 없는 서로게이트(WTF-8), 0xFF, 잘린 열, 과대 인코딩. 값 → 사람이 읽는 이름.
     * 바이트로 만든다(타이핑한 이스케이프는 도구가 풀어 버린다).
     */
    private const UNENCODABLE = [
        "\xED\xA0\x80" => 'lone high surrogate',
        "\xED\xB3\xBF" => 'lone low surrogate',
        "\xFF" => '0xFF',
        "a\xE2\x82" => 'truncated',
        "\xC0\xAF" => 'overlong',
    ];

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

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "빈 포트를 못 얻었다: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aps-' . bin2hex(random_bytes(6));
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

    /**
     * 경로마다의 응답 명세(`"METHOD /path"` → 명세 — `Fixtures/admin-body-server.php` 머리말). 기록을 비우고 새 nonce 를 둔다.
     *
     * @param array<string, array<string, mixed>> $routes
     */
    private static function route(array $routes): void
    {
        self::$nonce = bin2hex(random_bytes(6));
        file_put_contents(self::$dir . '/state.json', json_encode(['nonce' => self::$nonce, 'routes' => $routes === [] ? new \stdClass() : $routes], JSON_THROW_ON_ERROR));
        @unlink(self::$dir . '/sent.log');
    }

    /**
     * 이 nonce 로 서버가 받은 요청 — `METHOD 원래 대상` 을 받은 차례대로. 먼저 SETTLE 요청 하나를 보내고 그 기록이 보일 때까지
     * 기다린다: 서버는 연결을 하나씩 받고 기록을 쓴 뒤에야 다음 연결을 받으므로, SETTLE 의 기록이 있으면 앞의 요청은 전부 있다.
     * ⚠️ 그 답만 기다리면 안 된다 — 서버는 답한 **뒤** 기록을 쓰고(`LOCK_EX`), Windows 에서 그 사이의 읽기는 실패해 빈 목록이 됐다.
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

    /**
     * 토큰을 미리 받아 둔다 — 없는 사용자 하나를 읽고(가짜 서버는 404) 그 실패는 버린다. 버전은 설정이 정해 주므로(`adminServerVersion`)
     * fschmtt 는 serverinfo 를 부르지 않고, 그래서 `getVersion()` 은 더는 토큰을 받지 않는다.
     */
    private static function warm(\Fschmtt\Keycloak\Keycloak $kc): void
    {
        try {
            $kc->users()->get('r', 'warm-up');
        } catch (\Throwable) {
            // 404 — 토큰은 받았다
        }
    }

    private static function config(): KeycloakConfig
    {
        return new KeycloakConfig('http://127.0.0.1:' . self::$port, 'r', 'c', 'aps-client-secret');
    }

    /** 호출 하나의 결과 — `ok`, 또는 예외의 클래스 · 메시지 · 원인 클래스. */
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

    /** `TokenResponseCapTest::useTransport` 와 같다 — 수신자를 만들기 전에 부른다. */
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
     * 그 경로가 받을 답 — 읽기는 그 모양의 객체, 쓰기는 204(Keycloak 의 PUT · DELETE 와 같다).
     *
     * @return array<string, mixed>
     */
    private static function answer(string $verb, string $prefix): array
    {
        if ($verb !== 'GET') {
            return ['status' => 204];
        }

        return ['head' => $prefix === '/admin/realms/' ? '{"realm":"x"}' : '{"id":"x"}'];
    }

    /**
     * 열다섯 메서드 — [HTTP 메서드, 조각 앞의 경로, 부르는 법]. update 는 파사드가 받는 가장 작은 representation 을 준다.
     *
     * @return array<string, array{0: string, 1: string, 2: \Closure(AdminClient, string): mixed}>
     */
    private static function methods(): array
    {
        $r = self::REALM_PATH;

        return [
            'users.get' => ['GET', "$r/users/", static fn (AdminClient $a, string $v) => $a->users()->get($v)],
            'users.update' => ['PUT', "$r/users/", static fn (AdminClient $a, string $v) => $a->users()->update($v, new User())],
            'users.delete' => ['DELETE', "$r/users/", static fn (AdminClient $a, string $v) => $a->users()->delete($v)],
            'clients.get' => ['GET', "$r/clients/", static fn (AdminClient $a, string $v) => $a->clients()->get($v)],
            'clients.update' => ['PUT', "$r/clients/", static fn (AdminClient $a, string $v) => $a->clients()->update($v, new Client())],
            'clients.delete' => ['DELETE', "$r/clients/", static fn (AdminClient $a, string $v) => $a->clients()->delete($v)],
            'groups.get' => ['GET', "$r/groups/", static fn (AdminClient $a, string $v) => $a->groups()->get($v)],
            'groups.update' => ['PUT', "$r/groups/", static fn (AdminClient $a, string $v) => $a->groups()->update($v, new Group())],
            'groups.delete' => ['DELETE', "$r/groups/", static fn (AdminClient $a, string $v) => $a->groups()->delete($v)],
            'roles.get' => ['GET', "$r/roles/", static fn (AdminClient $a, string $v) => $a->roles()->get($v)],
            'roles.update' => ['PUT', "$r/roles/", static fn (AdminClient $a, string $v) => $a->roles()->update($v, new Role())],
            'roles.delete' => ['DELETE', "$r/roles/", static fn (AdminClient $a, string $v) => $a->roles()->delete($v)],
            'realms.get' => ['GET', '/admin/realms/', static fn (AdminClient $a, string $v) => $a->realms()->get($v)],
            'realms.update' => ['PUT', '/admin/realms/', static fn (AdminClient $a, string $v) => $a->realms()->update($v, new Realm())],
            'realms.delete' => ['DELETE', '/admin/realms/', static fn (AdminClient $a, string $v) => $a->realms()->delete($v)],
        ];
    }

    /** @return array<string, array{string, string}> 메서드 × `.` · `..` */
    public static function refusedRows(): array
    {
        $rows = [];
        foreach (array_keys(self::methods()) as $name) {
            foreach (['.', '..'] as $value) {
                $rows["$name · $value"] = [$name, $value];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string}> 메서드 × 유효한 UTF-8 인코딩이 없는 값 */
    public static function unencodableRows(): array
    {
        $rows = [];
        foreach (array_keys(self::methods()) as $name) {
            foreach (self::UNENCODABLE as $value => $label) {
                $rows["$name · $label"] = [$name, $value];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string, string}> 메서드 × 값 × 전송 */
    public static function encodedRows(): array
    {
        $rows = [];
        foreach (array_keys(self::methods()) as $name) {
            foreach (array_keys(self::ENCODED) as $value) {
                foreach (['curl', 'stream'] as $transport) {
                    $rows["$name · $value" . ($transport === 'curl' ? '' : ' · stream')] = [$name, $value, $transport];
                }
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string, string}> 메서드(raw) × 미리 인코딩한 조각 × 전송 */
    public static function passthroughRows(): array
    {
        $rows = [];
        foreach (['GET', 'PUT', 'DELETE'] as $verb) {
            foreach (self::ENCODED as $segment) {
                foreach (['curl', 'stream'] as $transport) {
                    $rows["$verb $segment" . ($transport === 'curl' ? '' : ' · stream')] = [$verb, $segment, $transport];
                }
            }
        }

        return $rows;
    }

    /**
     * `.` · `..` 는 요청 전에 거부한다 — 전송 오류, 이 문구, 원인 없음(값을 옮기는 원인을 달지 않는다). 차가운 클라이언트라 토큰 ·
     * serverinfo 도 나가지 않았어야 한다(규칙은 admin 요청 0 을 요구하고 토큰 요청은 어느 쪽이든 허용한다 — 여기서는 0 이다).
     */
    #[DataProvider('refusedRows')]
    public function testADotSegmentIsRefusedBeforeAnyRequest(string $name, string $value): void
    {
        $call = self::methods()[$name][2];
        self::route([]);
        $admin = new AdminClient(self::config());

        $outcome = self::outcome(static fn () => $call($admin, $value));
        $sent = self::received();
        $adminRequests = array_values(array_filter($sent, static fn (string $s): bool => str_contains($s, ' /admin/')));

        self::assertSame(
            ['outcome' => 'Xzawed\Keycloak\Exception\KeycloakTransportError: ' . self::MESSAGE . ' (cause: none)', 'admin requests' => []],
            ['outcome' => $outcome, 'admin requests' => $adminRequests],
            "$name('$value') — sent: " . json_encode($sent),
        );
    }

    /**
     * 유효한 UTF-8 인코딩이 없는 값은 요청 전에 거부한다 — 전송 오류, 이 문구, 원인 없음(값을 옮기지 않는다). 차가운 클라이언트라
     * 토큰 · serverinfo 도 나가지 않았어야 한다.
     */
    #[DataProvider('unencodableRows')]
    public function testAdminPathSegmentUnencodableValueIsRefusedBeforeAnyRequest(string $name, string $value): void
    {
        $call = self::methods()[$name][2];
        self::route([]);
        $admin = new AdminClient(self::config());

        $outcome = self::outcome(static fn () => $call($admin, $value));
        $sent = self::received();
        $adminRequests = array_values(array_filter($sent, static fn (string $s): bool => str_contains($s, ' /admin/')));

        self::assertSame(
            ['outcome' => 'Xzawed\Keycloak\Exception\KeycloakTransportError: ' . self::UNENCODABLE_MESSAGE . ' (cause: none)', 'admin requests' => []],
            ['outcome' => $outcome, 'admin requests' => $adminRequests],
            "$name(" . bin2hex($value) . ') — sent: ' . json_encode($sent),
        );
    }

    /**
     * import 의 되읽기 값은 본문의 id · realm 이다 — 본문이 JSON 으로 쓰이지 못하는 값(유효한 UTF-8 없음)이면 **본문 검사가 먼저**
     * 거부한다(`EncodableBody`, 다른 문구). 어느 쪽이든 POST 도 어떤 admin 요청도 나가지 않는다.
     */
    #[DataProvider('importUnencodableRows')]
    public function testAdminPathSegmentUnencodableImportIsRefusedBeforeThePost(string $name, string $value): void
    {
        $call = self::imports()[$name][1];
        self::route([]);
        $admin = new AdminClient(self::config());

        $outcome = self::outcome(static fn () => $call($admin, $value));
        $sent = self::received();
        $adminRequests = array_values(array_filter($sent, static fn (string $s): bool => str_contains($s, ' /admin/')));

        self::assertStringStartsWith('Xzawed\Keycloak\Exception\KeycloakTransportError: admin request failed: ', $outcome);
        self::assertSame([], $adminRequests, "$name(" . bin2hex($value) . ') — sent: ' . json_encode($sent));
    }

    /**
     * 나머지 값은 한 경로 조각으로— unreserved 밖의 바이트는 전부 대문자 `%XX`. 그 메서드의 HTTP 메서드로, 기대한 대상에, 정확히 한
     * 요청. 호출은 성공한다(서버는 그 대상에만 답한다).
     */
    #[DataProvider('encodedRows')]
    public function testAnyOtherValueIsSentAsExactlyOneEncodedSegment(string $name, string $value, string $transport): void
    {
        [$verb, $prefix, $call] = self::methods()[$name];
        $target = $prefix . self::ENCODED[$value];
        $this->useTransport($transport);
        $admin = new AdminClient(self::config());
        self::warm($admin->raw());   // 토큰을 지금 받는다 — 아래 기록은 그 호출의 요청만 담는다
        self::route(["$verb $target" => self::answer($verb, $prefix)]);

        $outcome = self::outcome(static fn () => $call($admin, $value));

        self::assertSame(
            ['requests' => ["$verb $target"], 'outcome' => 'ok'],
            ['requests' => self::received(), 'outcome' => $outcome],
            "$name('$value') [$transport]",
        );
    }

    /**
     * 파사드가 인코딩한 조각을 fschmtt 와 Guzzle 이 바꾸지 않고 보낸다 — `%2F` 는 그대로, `%25` 는 겹치지 않고, 아무것도 풀지 않고, `...`
     * 은 점 조각이 아니다. `raw()` 로 그 조각을 직접 넘겨 잰다(fschmtt 의 Query(GET) · Command(PUT · DELETE) 두 길).
     */
    #[DataProvider('passthroughRows')]
    public function testAPreEncodedSegmentGoesThroughFschmttAndGuzzleUnchanged(string $verb, string $segment, string $transport): void
    {
        $prefix = self::REALM_PATH . '/users/';
        $target = $prefix . $segment;
        $this->useTransport($transport);
        $kc = (new AdminClient(self::config()))->raw();
        self::warm($kc);
        self::route(["$verb $target" => self::answer($verb, $prefix)]);

        $outcome = self::outcome(match ($verb) {
            'GET' => static fn () => $kc->users()->get('r', $segment),
            'PUT' => static fn () => $kc->users()->update('r', $segment, new User()),
            default => static fn () => $kc->users()->delete('r', $segment),
        });

        self::assertSame(
            ['requests' => ["$verb $target"], 'outcome' => 'ok'],
            ['requests' => self::received(), 'outcome' => $outcome],
            "$verb $segment [$transport]",
        );
    }

    /**
     * import 는 POST 뒤에 **본문의** id · realm 이름으로 되읽는다 — fschmtt 는 그 값을 경로에 그대로 끼웠다(`..` 는 `GET /admin/` 으로
     * 접혔다). 이제 POST 앞에 `PathSegment` 로 거른다. [종류, 값을 담은 representation, POST 대상, 되읽기 앞 경로, 되읽기 답].
     *
     * @return array<string, array{0: string, 1: \Closure(AdminClient, string): mixed, 2: string, 3: string, 4: string}>
     */
    private static function imports(): array
    {
        return [
            'clients.import' => ['client', static fn (AdminClient $a, string $v) => $a->clients()->import(new Client(id: $v, clientId: 'q')), self::REALM_PATH . '/clients', self::REALM_PATH . '/clients/', '{"id":"x"}'],
            'realms.import' => ['realm', static fn (AdminClient $a, string $v) => $a->realms()->import(new Realm(realm: $v)), '/admin/realms', '/admin/realms/', '{"realm":"x"}'],
        ];
    }

    /** @return array<string, array{string, string}> import × `.` · `..` */
    public static function importRefusedRows(): array
    {
        $rows = [];
        foreach (array_keys(self::imports()) as $name) {
            foreach (['.', '..'] as $value) {
                $rows["$name · $value"] = [$name, $value];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string}> import × 유효한 UTF-8 인코딩이 없는 값 */
    public static function importUnencodableRows(): array
    {
        $rows = [];
        foreach (array_keys(self::imports()) as $name) {
            foreach (self::UNENCODABLE as $value => $label) {
                $rows["$name · $label"] = [$name, $value];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string}> import × 값(보통 id 포함) */
    public static function importEncodedRows(): array
    {
        $rows = [];
        foreach (array_keys(self::imports()) as $name) {
            foreach (['normal-id' => 'normal-id', 'a/b' => 'a%2Fb', 'a b' => 'a%20b', 'x?y' => 'x%3Fy', 'x#y' => 'x%23y', '...' => '...'] as $value => $segment) {
                $rows["$name · $value"] = [$name, $value];
            }
        }

        return $rows;
    }

    /** 본문의 id · realm 이 `.` · `..` 면 아무것도 보내지 않는다 — POST 도 없다(만들어 놓고 되읽지 못하는 일이 없게). */
    #[DataProvider('importRefusedRows')]
    public function testImportRereadPathSegmentRefusesADotBeforeThePost(string $name, string $value): void
    {
        $call = self::imports()[$name][1];
        self::route([]);
        $admin = new AdminClient(self::config());

        $outcome = self::outcome(static fn () => $call($admin, $value));
        $sent = self::received();
        $adminRequests = array_values(array_filter($sent, static fn (string $s): bool => str_contains($s, ' /admin/')));

        self::assertSame(
            ['outcome' => 'Xzawed\Keycloak\Exception\KeycloakTransportError: ' . self::MESSAGE . ' (cause: none)', 'admin requests' => []],
            ['outcome' => $outcome, 'admin requests' => $adminRequests],
            "$name('$value') — sent: " . json_encode($sent),
        );
    }

    /** POST 는 그대로고, 되읽기는 `get()` 이 보내는 것과 같은 인코딩된 한 조각이다. 결과 representation 도 되읽은 것이다. */
    #[DataProvider('importEncodedRows')]
    public function testImportRereadPathSegmentSendsThePostThenOneEncodedSegment(string $name, string $value): void
    {
        [, $call, $post, $prefix, $answer] = self::imports()[$name];
        $segment = rawurlencode($value);
        $admin = new AdminClient(self::config());
        self::warm($admin->raw());
        self::route(["POST $post" => ['status' => 201], "GET $prefix$segment" => ['head' => $answer]]);

        $outcome = self::outcome(static fn () => $call($admin, $value));

        self::assertSame(
            ['requests' => ["POST $post", "GET $prefix$segment"], 'outcome' => 'ok'],
            ['requests' => self::received(), 'outcome' => $outcome],
            "$name('$value')",
        );
    }
}
