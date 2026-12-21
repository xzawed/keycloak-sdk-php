<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use Fschmtt\Keycloak\Representation\Group;
use Fschmtt\Keycloak\Representation\User;
use GuzzleHttp\Client as GuzzleClient;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Http\HttpOptions;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * SDK 는 POST 를 스스로 두 번 보내지 않는다(등록부 `reused-conn-post-resend` — 아홉 SDK 의 계약). libcurl 은 다시 쓴 연결이 응답 바이트
 * 없이 끊기면 그 요청을 메서드와 상관없이 새 연결로 다시 보낸다 — 응답 바이트가 없으면 서버가 처리했는지 알 수 없어, 처리된 코드 교환 ·
 * 회전하는 refresh · 로그아웃 · admin 생성이 두 번 일어난다. 그래서 SDK 가 만드는 Guzzle 클라이언트는 POST 마다 새 연결을 맺는다
 * (`CURLOPT_FRESH_CONNECT` — `HttpOptions::stack()`). 새 연결이 응답 없이 끊기면 curl 은 다시 보내지 않는다(cURL error 52).
 *
 * 가짜 Keycloak(`Fixtures/reused-post-drop-server.php`)은 다시 쓴 연결로 온 POST 를 다 읽고 답 없이 닫는다. 대조군: 고치기 전 같은
 * 시험은 `1 POST …` · `1 POST … dropped` · `2 POST …` 를 받았다(서버가 그 POST 를 두 번 받았다).
 */
final class ReusedConnectionPostTest extends TestCase
{
    private static int $port = 0;
    private static string $dir = '';
    /** @var resource|null */
    private static $proc = null;

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "빈 포트를 못 얻었다: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rcp-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, __DIR__ . '/Fixtures/reused-post-drop-server.php', (string) self::$port, self::$dir . '/sent.log'],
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
                usleep(50_000); // 그 시험 연결이 닫힌 것을 서버가 본 뒤에 시작한다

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
        foreach (['sent.log', 'server.out', 'server.err'] as $f) {
            @unlink(self::$dir . '/' . $f);
        }
        @rmdir(self::$dir);
    }

    protected function setUp(): void
    {
        @unlink(self::$dir . '/sent.log');
    }

    /**
     * 서버가 받은 요청 — `<연결 번호> <METHOD> <경로>[ dropped]`. 연결 번호는 이 시험의 첫 연결을 1 로 다시 센다(서버는 프로세스 내내 센다).
     *
     * @return list<string>
     */
    private static function received(): array
    {
        $lines = @file(self::$dir . '/sent.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $lines = $lines === false ? [] : $lines;
        $base = null;
        $out = [];
        foreach ($lines as $line) {
            [$no, $rest] = explode(' ', $line, 2);
            $base ??= (int) $no - 1;
            $out[] = ((int) $no - $base) . ' ' . $rest;
        }

        return $out;
    }

    private static function config(): KeycloakConfig
    {
        return new KeycloakConfig('http://127.0.0.1:' . self::$port, 'r', 'c', 'rcp-client-secret');
    }

    /**
     * @return iterable<string, array{0: \Closure(KeycloakClient): mixed, 1: string}>
     */
    public static function authPosts(): iterable
    {
        $p = '/realms/r/protocol/openid-connect';
        yield 'introspect' => [static fn (KeycloakClient $kc) => $kc->auth()->introspect('tok'), "$p/token/introspect"];
        yield 'client_credentials' => [static fn (KeycloakClient $kc) => $kc->auth()->clientCredentialsToken(), "$p/token"];
        yield 'refresh' => [static fn (KeycloakClient $kc) => $kc->auth()->refresh('rt'), "$p/token"];
        yield 'logout' => [static fn (KeycloakClient $kc) => $kc->auth()->logout('rt'), "$p/logout"];
    }

    /**
     * auth 레인의 POST 둘 — 둘째는 첫째가 남긴 쉬는 연결이 아니라 새 연결로 가고, 서버는 각 POST 를 한 번 받는다. 고치기 전에는 둘째가
     * 첫 연결에 실려 떨어지고 새 연결로 다시 보내졌다(호출은 성공 — 실패가 아니라 중복이 결함이다).
     *
     * @param \Closure(KeycloakClient): mixed $call
     */
    #[DataProvider('authPosts')]
    public function testReusedConnPostResendAuthLaneSendsEachPostOnce(\Closure $call, string $path): void
    {
        $kc = KeycloakClient::create(self::config());
        $call($kc);
        $call($kc);

        self::assertSame(["1 POST $path", "2 POST $path"], self::received());
    }

    /**
     * admin 레인 — 토큰 부여(POST) 뒤 생성 POST 둘이 저마다 새 연결로 가고 한 번씩만 닿는다. 고치기 전에는 첫 생성이 부여의 연결에 실려
     * 떨어지고 다시 보내졌다 — 사용자 · 그룹을 두 번 만들려 한다(둘째는 409 거나, 이름이 겹치지 않는 자원이면 중복이다).
     */
    public function testReusedConnPostResendAdminLaneSendsEachCreateOnce(): void
    {
        $admin = KeycloakClient::create(self::config())->admin();
        $admin->users()->create(new User(username: 'u1'));
        $admin->groups()->create(new Group(name: 'g1'));

        $got = self::received();
        self::assertSame([], array_values(array_filter($got, static fn (string $l): bool => str_ends_with($l, ' dropped'))), implode("\n", $got));
        self::assertSame(
            ['POST /realms/r/protocol/openid-connect/token', 'POST /admin/realms/r/users', 'POST /admin/realms/r/groups'],
            array_map(static fn (string $l): string => explode(' ', $l, 2)[1], $got),
        );
    }

    /** POST 만 새 연결이다 — GET(JWKS · admin 읽기)은 쉬는 연결을 그대로 다시 쓴다(되풀이해도 결과가 같다). */
    public function testReusedConnPostResendGetStillReusesTheConnection(): void
    {
        $http = new GuzzleClient(['handler' => HttpOptions::stack(self::config())] + HttpOptions::guzzle(self::config()));
        $url = 'http://127.0.0.1:' . self::$port . '/realms/r/protocol/openid-connect/certs';
        $http->request('GET', $url);
        $http->request('GET', $url);

        $p = '/realms/r/protocol/openid-connect/certs';
        self::assertSame(["1 GET $p", "1 GET $p"], self::received());
    }
}
