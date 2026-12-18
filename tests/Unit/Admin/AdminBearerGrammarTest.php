<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use Fschmtt\Keycloak\Exception\VersionDetectionException;
use Fschmtt\Keycloak\Representation\Role;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Xzawed\Keycloak\ClientCredentialsTokenProvider;
use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\Internal\BearerToken;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * admin Bearer 의 문법 — 아홉 언어가 같은 규칙(등록부 `bearer-token-grammar-divergent`): 양끝의 SP·HTAB·CR·LF 만(그 밖은 아니다)
 * 다듬고, 나머지가 RFC 6750 `b64token`(`[A-Za-z0-9-._~+/]+=*`, ASCII)이면 `Authorization: Bearer <나머지>` 로 보내고, 아니면 요청을
 * 보내지 않는다. 술어는 하나다(`Internal\BearerToken::sendable`).
 *
 * PHP 의 admin 레인은 **부여 시점에 받거나 거부하는** 갈래다 — fschmtt 가 토큰을 스스로 받아(`Client::fetchTokens`) 자기 저장소에
 * 두고 헤더를 스스로 만든다. SDK 는 보내는 값을 고쳐 쓸 수 없다: 저장소는 fschmtt 의 것이고, 헤더 값은 psr7 이 `new Request()`
 * 에서 — 핸들러 스택의 어떤 미들웨어보다 먼저 — 검증한다(CR·LF·NUL 이 든 값은 거기서 던지고, 양끝 SP·HTAB 은 거기서 다듬는다).
 * 그래서 토큰 응답을 보는 미들웨어(`BearerToken::grantMiddleware`)가 **다듬을 필요가 없는** b64token 만 받는다 — lf·crlf·lead-tab 도
 * 거부 칸이다. 소비자는 admin 레인에 토큰을 넣을 수 없고, IdP 는 그런 토큰을 주지 않는다. `ClientCredentialsTokenProvider` 는 자기
 * 캐시를 가지므로 다듬은 값을 캐시한다.
 *
 * ⚠️ fschmtt 는 access token 을 lcobucci 로 **JWT 로 파싱**한다 — 점 둘로 가른 base64url 세 조각이 아니면(plain·pad) 문법과 무관하게
 * 거기서 실패한다(auth 계급 · `the access token is not a JWT`). 그래서 다듬기·가운데 공백 칸을 fschmtt 가 받아들일 JWT 에도 다시
 * 잰다(`jwt-*`). 잘못된 UTF-8 은 문법보다 앞에서 본문째 거부된다(`json` — 엄격한 해석).
 *
 * 수정 전 실측(2026-10-29, 이 파일을 수정 전 코드에서 돌림): sodium 이 있으면 표준 표의 거부 칸과 `jwt-*` 는 전부 lcobucci 가 파싱에서
 * 거부했다 — 파사드는 `admin request failed unexpectedly`(원인 `InvalidTokenStructure`·`CannotDecodeContent`, 잘못된 UTF-8 은 fschmtt
 * 의 `JsonException`)이고 admin 요청은 없었다. sodium 이 없으면 lcobucci 가 base64url 안의 공백을 건너뛰어 `jwt-lead-tab` 이
 * `Bearer  \t<JWT>` 로, `jwt-inner-sp`·`jwt-inner-tab` 이 가운데 공백째 나갔다 — 판정이 SDK 가 아니라 확장에 달려 있었다.
 *
 * ⚠️ 하네스 상태는 정적이다 — 토큰은 시험 인자로 넘기지 않는다(트레이스 인자에 실려 `(string) $e` 가 따라간다 — `AdminBearerHeaderLeakTest`).
 */
final class AdminBearerGrammarTest extends TestCase
{
    private const GRANT_REFUSED = 'admin token request failed: the access token is not a valid RFC 6750 bearer token (b64token)';
    private const PROVIDER_REFUSED = 'client-credentials failed: the access token is not a valid RFC 6750 bearer token (b64token)';
    /** fschmtt 의 파서(lcobucci)가 읽지 못하는 access token — 부여 미들웨어가 같은 파서로 먼저 거부한다. 문법과 무관하다. */
    private const NOT_A_JWT = 'admin token request failed: the access token cannot be read as a JWT';
    private const REFRESH_NOT_A_JWT = 'admin token request failed: the refresh token cannot be read as a JWT';
    /** 잘못된 UTF-8 을 담은 토큰 응답 — 엄격한 해석이 본문째 거부한다(RFC 8259 §8.1). */
    private const GRANT_NOT_JSON = 'admin token request failed: the token response is not JSON';
    private const GRANT_NO_TOKEN = 'admin token request failed: the token response has no access_token';
    private const TOKEN_SUFFIX = '/protocol/openid-connect/token';

    private static string $dir = '';
    private static int $port = 0;
    /** @var resource|null */
    private static $proc = null;
    /** @var array<string, array{string, string, ?string}>|null */
    private static ?array $table = null;

    protected function setUp(): void
    {
        ini_set('zend.exception_ignore_args', '0');
    }

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "빈 포트를 못 얻었다: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bg-idp-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::serve('');
        $env = getenv();
        $env['BG_STATE'] = self::$dir;
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . self::$port, __DIR__ . '/../Fixtures/bearer-idp-router.php'],
            [0 => ['pipe', 'r'], 1 => ['file', self::$dir . '/server.out', 'a'], 2 => ['file', self::$dir . '/server.err', 'a']],
            $pipes,
            self::$dir,
            $env,
        );
        self::assertIsResource($proc, '가짜 IdP 프로세스를 못 띄웠다');
        self::$proc = $proc;
        // ⚠️ 치명 오류·exit 는 tearDownAfterClass 를 건너뛴다 — `php -S` 가 고아로 남아 포트를 쥐지 않게(TokenResponseCapTest 와 같다).
        register_shutdown_function(static function (): void {
            self::stopIdp();
        });
        for ($i = 0; $i < 500; $i++) {
            $c = @fsockopen('127.0.0.1', self::$port, $en, $es, 0.2);
            if ($c !== false) {
                fclose($c);

                return;
            }
            usleep(20_000);
        }
        self::fail('가짜 IdP 가 뜨지 않았다');
    }

    public static function tearDownAfterClass(): void
    {
        self::stopIdp();
    }

    private static function stopIdp(): void
    {
        if (self::$proc !== null) {
            proc_terminate(self::$proc);
            proc_close(self::$proc);
            self::$proc = null;
        }
        foreach (['state.json', 'requests.log', 'server.out', 'server.err'] as $f) {
            @unlink(self::$dir . '/' . $f);
        }
        @rmdir(self::$dir);
    }

    /**
     * id => [토큰, admin 레인의 기대, 술어(`sendable`)의 값]. admin 의 기대: `sent`(그대로 나간다) · `grammar`(문법이 부여를 거부한다)
     * · `jwt`(fschmtt 가 JWT 가 아니라 거부한다). 표준 표, 그다음 PHP 의 덧붙임 — 문자열이 바이트라 잘못된 UTF-8 한 바이트, 그리고 fschmtt
     * 가 받아들일 JWT 위의 다듬기·가운데 공백.
     *
     * @return array<string, array{string, string, ?string}>
     */
    private static function table(): array
    {
        if (self::$table !== null) {
            return self::$table;
        }
        $jwt = self::jwt();
        $sig = (int) strrpos($jwt, '.') + 1;
        $inner = static fn (string $c): string => substr($jwt, 0, $sig + 8) . $c . substr($jwt, $sig + 8);

        return self::$table = [
            'plain' => ['abc.DEF-ghi_jkl~mno+pqr/stu', 'jwt', 'abc.DEF-ghi_jkl~mno+pqr/stu'],
            'pad' => ['abc==', 'jwt', 'abc=='],
            'jwt' => [$jwt, 'sent', $jwt],
            'lf' => ["abc\n", 'grammar', 'abc'],
            'crlf' => ["abc\r\n", 'grammar', 'abc'],
            'lead-tab' => [" \tabc\t ", 'grammar', 'abc'],
            'inner-sp' => ['a bc', 'grammar', null],
            'inner-tab' => ["a\tbc", 'grammar', null],
            'inner-crlf' => ["a\r\nX-Evil: 1", 'grammar', null],
            'mid-pad' => ['a=bc', 'grammar', null],
            'empty' => ['', 'grammar', null],
            'blank' => [" \t\r\n", 'grammar', null],
            'latin1' => ["abc\u{00E9}", 'grammar', null],
            'above-ff' => ["abc\u{0100}", 'grammar', null],
            'c1' => ["abc\u{0085}", 'grammar', null],
            'nul' => ["abc\0", 'grammar', null],
            'del' => ["abc\x7F", 'grammar', null],
            'nbsp' => ["abc\u{00A0}", 'grammar', null],
            'ideographic' => ["\u{3000}abc", 'grammar', null],
            'vt' => ["abc\x0B", 'grammar', null],
            'invalid-utf8' => ["abc\xFF", 'json', null],
            'jwt-lf' => [$jwt . "\n", 'grammar', $jwt],
            'jwt-crlf' => [$jwt . "\r\n", 'grammar', $jwt],
            'jwt-lead-tab' => [" \t" . $jwt . "\t ", 'grammar', $jwt],
            'jwt-inner-sp' => [$inner(' '), 'grammar', null],
            'jwt-inner-tab' => [$inner("\t"), 'grammar', null],
        ];
    }

    /** @return array<string, array{string}> */
    public static function ids(): array
    {
        $out = [];
        foreach (array_keys(self::table()) as $id) {
            $out[$id] = [$id];
        }

        return $out;
    }

    /**
     * (a) 파사드 — 토큰 부여는 첫 자원 접근의 버전 탐지에서 난다. 문법 밖이면 부여가 거부되고 캐시되지 않아 다음 호출이 IdP 에 다시
     * 묻고, admin 요청은 나가지 않는다. 문법 안이면 캐시되고 모든 admin 요청이 그 토큰 그대로를 싣는다. `roles()->update` 는 fschmtt 의
     * `Roles` 가 아니라 `RenamableRoles` 를 거치는 다른 길이다.
     */
    #[DataProvider('ids')]
    public function testTheFacadeTakesOnlyAGrantUnderTheGrammarAndCachesNoOther(string $id): void
    {
        [, $expect] = self::table()[$id];
        self::serve($id);
        $admin = KeycloakClient::create(self::config())->admin();
        $first = self::thrown(static fn (): int => count($admin->users()->search()));
        $second = self::thrown(static fn (): int => count($admin->users()->search()));
        $grants = self::tokenRequests();
        $sent = self::adminRequests();
        self::serve($id);
        $roles = KeycloakClient::create(self::config())->admin()->roles();
        $rename = self::thrown(static function () use ($roles): void {
            $roles->update('n', new Role(name: 'n'));
        });
        $sent = array_merge($sent, self::adminRequests());

        if ($expect === 'sent') {
            foreach (['search' => $first, 'search again' => $second, 'roles update' => $rename] as $call => $e) {
                self::assertNull($e, "$id $call: " . self::describe($e));
            }
            self::assertSame(1, $grants, "$id: 쓸 수 있는 토큰은 캐시된다");
            self::assertNotSame([], $sent);
            foreach ($sent as [$method, $path, $auth]) {
                self::assertSame('Bearer ' . self::table()[$id][0], $auth, "$id $method $path");
            }

            return;
        }
        foreach (['search' => $first, 'search again' => $second, 'roles update' => $rename] as $call => $e) {
            // 끝까지 온 쓸 수 없는 부여는 auth 계급이다 — admin 요청은 하나도 나가지 않았다(등록부 token-response-class-divergent).
            // `KeycloakAuthError` 는 final 이라 instanceOf 가 정확한 클래스 검사다.
            self::assertInstanceOf(KeycloakAuthError::class, $e, "$id $call: " . self::describe($e));
            self::assertSame(self::refusal($expect), $e->getMessage(), "$id $call");
            self::assertNull($e->oauthError, "$id $call");
            self::assertQuotesNoToken($id, $e, true);
        }
        self::assertSame(2, $grants, "$id: 거부한 부여는 캐시되지 않는다 — 다음 호출이 IdP 에 다시 묻는다");
        self::assertSame([], $sent, "$id: admin 요청은 나가지 않는다");
    }

    /**
     * admin 의 자기 토큰 부여(S5)가 **끝까지 온 응답**으로 실패하는 칸 — 상태가 있든(503 · 400 · 404 · 403 · 409 · 401) 쓸 수 없는
     * 2xx 든 auth 계급이다(등록부 `token-response-class-divergent` · auth 클라이언트의 같은 칸과 같다). 상태는 메시지에, OAuth 코드는
     * `oauthError` 에 싣는다.
     *
     * ⚠️ 왜 admin 계급이 아닌가: 상태로 형을 고르면 토큰 엔드포인트의 404 가 `KeycloakNotFoundError` 가 되어, 토큰을 못 받은
     * `users()->delete()` 가 admin 요청 0 번에 「이미 없다」로 읽혔다(실측 2026-11-10 — go #952 가 고친 것과 같은 위험). 403 · 409 도
     * 같다(Forbidden · Conflict).
     *
     * @return array<string, array{int, string, string, string, ?string}> [상태, Content-Type, 본문, 메시지, oauthError]
     */
    public static function grantResponses(): array
    {
        $head = 'admin token request failed: HTTP ';

        return [
            '503 HTML' => [503, 'text/html', '<html>Service Unavailable</html>', $head . '503', null],
            '400 HTML' => [400, 'text/html', '<html>Bad Request</html>', $head . '400', null],
            '400 HTML typed as JSON' => [400, 'application/json', '<html>Bad Request</html>', $head . '400', null],
            '401 invalid_client' => [401, 'application/json', '{"error":"invalid_client"}', $head . '401 (invalid_client)', 'invalid_client'],
            '403 access_denied' => [403, 'application/json', '{"error":"access_denied"}', $head . '403 (access_denied)', 'access_denied'],
            '404 realm missing' => [404, 'application/json', '{"error":"Realm does not exist"}', $head . '404', null],
            '409 conflict' => [409, 'application/json', '{"error":"conflict"}', $head . '409 (conflict)', 'conflict'],
            // 200 이 `application/json` 이 아니면 본문이 무엇이든 Content-Type 의 거부다(`RepeatedMemberNameTest` R4 — 예전에는 GRANT_NOT_JSON).
            '200 HTML' => [200, 'text/html', '<html>login</html>', 'admin token request failed: token response Content-Type is not application/json', null],
            '200 HTML typed as JSON' => [200, 'application/json', '<html>login</html>', self::GRANT_NOT_JSON, null],
            '200 without access_token' => [200, 'application/json', '{"token_type":"Bearer","expires_in":300}', self::GRANT_NO_TOKEN, null],
            '200 access_token not a string' => [200, 'application/json', '{"access_token":7,"token_type":"Bearer"}', self::GRANT_NO_TOKEN, null],
            '200 array, not an object' => [200, 'application/json', '["access_token"]', self::GRANT_NO_TOKEN, null],
            // 잘못된 UTF-8 이 토큰 밖에 있어도 본문째 거부한다 — 관대하게 풀면 쓸 수 없는 응답을 성공으로 넘긴다.
            '200 invalid UTF-8 outside the token' => [200, 'application/json', 'JWT-WITH-BAD-SCOPE', self::GRANT_NOT_JSON, null],
            // 리다이렉트는 따라가지 않고 http_errors 는 400 미만을 통과시킨다 — 수정 전 fschmtt 는 토큰을 실은 302 를 받아들였고, 빈
            // 302 는 분류되지 않은 `JsonException`(그물 `admin request failed unexpectedly`)이었다(독립 레그 실측).
            '302 empty' => [302, 'text/html', '', $head . '302', null],
            '302 carrying a token' => [302, 'application/json', 'GOOD-TOKEN', $head . '302', null],
            // fschmtt 는 access token 을 저장한 **뒤** 참인 refresh_token 을 푼다 — 수정 전 거기서 실패하면 그 access token 이 남아 다음
            // 호출이 부여 없이 나갔고, 메시지는 access token 을 탓했다(독립 레그 · Grok 레그가 따로 찾음).
            '200 refresh_token not a JWT' => [200, 'application/json', 'OPAQUE-REFRESH', self::REFRESH_NOT_A_JWT, null],
            '200 refresh_token a number' => [200, 'application/json', 'NUMBER-REFRESH', self::REFRESH_NOT_A_JWT, null],
            // 점 둘이지만 base64url JSON 이 아니다(lcobucci `CannotDecodeContent`) · 클레임 형식이 틀렸다(`exp` null — lcobucci 의 `\TypeError`).
            '200 access token a.b.c' => [200, 'application/json', 'ABC-ACCESS', self::NOT_A_JWT, null],
            '200 access token with a null exp' => [200, 'application/json', 'NULL-EXP-ACCESS', self::NOT_A_JWT, null],
        ];
    }

    /**
     * 칸 본문의 자리표시를 실제 본문으로 — 토큰은 시험 인자로 넘기지 않는다(트레이스 인자에 실린다 — 클래스 docblock).
     */
    private static function grantBody(string $body): string
    {
        $jwt = self::jwt();
        $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
        $nullExp = $b64('{"alg":"HS256","typ":"JWT"}') . '.' . $b64('{"sub":"svc","exp":null}') . '.' . $b64('sig');

        return match ($body) {
            'JWT-WITH-BAD-SCOPE' => '{"access_token":"' . $jwt . '","token_type":"Bearer","scope":"a' . "\xFF" . '"}',
            'GOOD-TOKEN' => '{"access_token":"' . $jwt . '","token_type":"Bearer","expires_in":300}',
            'OPAQUE-REFRESH' => '{"access_token":"' . $jwt . '","token_type":"Bearer","refresh_token":"opaque-refresh-value"}',
            'NUMBER-REFRESH' => '{"access_token":"' . $jwt . '","token_type":"Bearer","refresh_token":12345}',
            'ABC-ACCESS' => '{"access_token":"a.b.c","token_type":"Bearer"}',
            'NULL-EXP-ACCESS' => '{"access_token":"' . $nullExp . '","token_type":"Bearer"}',
            // B2 · zero — an OAuth `error` beside a token fschmtt reads (the B2 token is the one the nine lanes are measured with).
            'ERROR-BESIDE-TOKEN' => '{"error":"invalid_grant","access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl","token_type":"Bearer","expires_in":300}',
            'ZERO-BESIDE-TOKEN' => '{"error":"0","access_token":"' . $jwt . '","token_type":"Bearer","expires_in":300}',
            // number · false — an `error` that is no string names an error too (registry token-response-residual-divergence A)
            'NUMBER-BESIDE-TOKEN' => '{"error":0,"access_token":"' . $jwt . '","token_type":"Bearer","expires_in":300}',
            'FALSE-BESIDE-TOKEN' => '{"error":false,"access_token":"' . $jwt . '","token_type":"Bearer","expires_in":300}',
            default => $body,
        };
    }

    /**
     * admin 의 토큰 부여가 **성공 상태(200)** 로 OAuth `error` 를 실어 왔다 — 오류 상태의 같은 본문처럼 실패한다: 같은 형 · 같은 메시지
     * (`admin token request failed: HTTP <상태> (<코드>)`) · 같은 코드 유도(보낸 비밀과 겹치면 싣지 않는다). 옆의 토큰은 저장되지 않고
     * 그 토큰을 실은 admin 요청은 나가지 않는다(등록부 `auth-2xx-error-code-divergent` — 수정 전: B1 은 코드 없이 `no access_token`,
     * B2 는 그 토큰으로 admin 요청이 나갔다). `zero` 는 `"0"` — 비어 있지 않은 문자열이다(PHP 의 `empty()` 는 비었다고 본다).
     *
     * @return array<string, array{string, string, ?string}> [본문, 메시지, oauthError]
     */
    public static function successStatusOAuthErrorGrants(): array
    {
        $head = 'admin token request failed: HTTP 200';

        return [
            'B1' => ['{"error":"invalid_grant","error_description":"d"}', "$head (invalid_grant)", 'invalid_grant'],
            'B2' => ['ERROR-BESIDE-TOKEN', "$head (invalid_grant)", 'invalid_grant'],
            'zero' => ['ZERO-BESIDE-TOKEN', $head, null],
            // an `error` that is no string — a number, false — names an error with no code (registry
            // token-response-residual-divergence A — it was the control below: the token beside it was used)
            'number' => ['NUMBER-BESIDE-TOKEN', $head, null],
            'false' => ['FALSE-BESIDE-TOKEN', $head, null],
        ];
    }

    #[DataProvider('successStatusOAuthErrorGrants')]
    public function testSuccessStatusOAuthErrorFailsTheAdminGrantAndSendsNoAdminRequest(string $body, string $message, ?string $code): void
    {
        self::serveRaw(200, 'application/json', self::grantBody($body));
        $admin = KeycloakClient::create(self::config())->admin();
        $first = self::thrown(static fn (): int => count($admin->users()->search()));
        // 같은 클라이언트의 두 번째 호출 — 실패한 부여에서 아무것도 저장되지 않아 IdP 에 다시 묻고 같은 이유로 실패한다.
        $second = self::thrown(static fn (): int => count($admin->users()->search()));

        foreach (['first' => $first, 'second' => $second] as $call => $e) {
            self::assertInstanceOf(KeycloakAuthError::class, $e, "$call: " . self::describe($e));   // final — 정확한 클래스다
            self::assertSame($message, $e->getMessage(), $call);
            self::assertSame($code, $e->oauthError, $call);
        }
        self::assertSame(2, self::tokenRequests(), '호출마다 부여가 한 번씩 나갔다 — 실패한 부여는 저장되지 않는다');
        self::assertSame([], self::adminRequests(), 'admin 요청은 나가지 않는다 — `error` 옆의 토큰을 쓰지 않는다');
    }

    /**
     * null 과 빈 문자열 `error` 는 오류가 아니다 — 옆의 토큰과 함께 예전처럼 받아들인다(위 칸의 대조군). 숫자 · false 는 이제 위 칸이다(등록부
     * token-response-residual-divergence A).
     *
     * @return array<string, array{string}> `error` 자리의 JSON 리터럴
     */
    public static function successStatusOAuthErrorIgnored(): array
    {
        return ['empty string' => ['""'], 'null' => ['null']];
    }

    #[DataProvider('successStatusOAuthErrorIgnored')]
    public function testSuccessStatusOAuthErrorIgnoresANullOrEmptyError(string $literal): void
    {
        self::serveRaw(200, 'application/json', '{"error":' . $literal . ',"access_token":"' . self::jwt() . '","token_type":"Bearer","expires_in":300}');
        $admin = KeycloakClient::create(self::config())->admin();
        $e = self::thrown(static fn (): int => count($admin->users()->search()));

        self::assertNull($e, self::describe($e));
        self::assertSame(1, self::tokenRequests(), '부여는 한 번 — 받아들여 저장했다');
        self::assertNotSame([], self::adminRequests(), 'admin 요청이 나갔다');
    }

    #[DataProvider('grantResponses')]
    public function testAGrantThatArrivedButIsUnusableIsAnAuthErrorAndSendsNoAdminRequest(
        int $status,
        string $type,
        string $body,
        string $message,
        ?string $code,
    ): void {
        self::serveRaw($status, $type, self::grantBody($body));
        $admin = KeycloakClient::create(self::config())->admin();
        $first = self::thrown(static fn (): int => count($admin->users()->search()));
        // 같은 클라이언트의 두 번째 호출 — 거부한 부여에서 아무것도 저장되지 않아 IdP 에 다시 묻고 같은 이유로 실패한다.
        $second = self::thrown(static fn (): int => count($admin->users()->search()));

        foreach (['first' => $first, 'second' => $second] as $call => $e) {
            self::assertInstanceOf(KeycloakAuthError::class, $e, "$call: " . self::describe($e));   // final — 정확한 클래스다
            self::assertSame($message, $e->getMessage(), $call);
            self::assertSame($code, $e->oauthError, $call);
        }
        self::assertSame(2, self::tokenRequests(), '호출마다 부여가 한 번씩 나갔다 — 거부한 부여는 저장되지 않는다');
        self::assertSame([], self::adminRequests(), 'admin 요청은 나가지 않는다 — 토큰 엔드포인트의 상태가 자원의 상태로 읽히면 안 된다');
    }

    /**
     * fschmtt 는 참인 refresh_token 만 푼다(`if ($tokens['refresh_token'])`) — 거짓인 값은 건너뛰고 그 부여를 쓴다. 미들웨어도 같은
     * 조건이어야 한다: `!== null` 로 넓혀도 다른 시험이 다 통과했는데 그것은 쓸 수 있는 부여를 거부한다(독립 레그의 변이).
     *
     * @return array<string, array{string}> refresh_token 자리의 JSON 리터럴
     */
    public static function falsyRefreshTokens(): array
    {
        return ['empty string' => ['""'], 'string zero' => ['"0"'], 'null' => ['null'], 'false' => ['false'], 'zero' => ['0'], 'empty array' => ['[]']];
    }

    #[DataProvider('falsyRefreshTokens')]
    public function testAFalsyRefreshTokenIsSkippedAsFschmttSkipsIt(string $literal): void
    {
        self::serveRaw(200, 'application/json', '{"access_token":"' . self::jwt() . '","token_type":"Bearer","expires_in":300,"refresh_token":' . $literal . '}');
        $admin = KeycloakClient::create(self::config())->admin();
        $e = self::thrown(static fn (): int => count($admin->users()->search()));

        self::assertNull($e, self::describe($e));
        self::assertSame(1, self::tokenRequests(), '부여는 한 번 — 받아들여 저장했다');
        self::assertNotSame([], self::adminRequests(), 'admin 요청이 나갔다');
    }

    /** 거부 종류의 메시지 — `grammar`(문법 밖) · `json`(JSON 아님) · 그 밖은 `jwt`(fschmtt 가 JWT 가 아니라 거부). */
    private static function refusal(string $expect): string
    {
        return match ($expect) {
            'grammar' => self::GRANT_REFUSED,
            'json' => self::GRANT_NOT_JSON,
            default => self::NOT_A_JWT,
        };
    }

    /**
     * (b) 탈출구 `raw()` 는 하위 fschmtt 클라이언트와 그것이 내는 오류를 내보낸다(§4(b)) — 문법이 거부한 부여는 Guzzle 의
     * `RequestException`(SDK 문구, 응답·원인 없음)이고, fschmtt 의 버전 탐지가 그것을 감싼다(`TokenResponseCap` 의 거부와 같은 꼴).
     */
    #[DataProvider('ids')]
    public function testRawGetsTheLowerLibraryErrorForARefusedGrant(string $id): void
    {
        [, $expect] = self::table()[$id];
        self::serve($id);
        $raw = KeycloakClient::create(self::config())->admin()->raw();
        $e = self::thrown(static fn (): int => count($raw->users()->all('r')));
        $sent = self::adminRequests();

        if ($expect === 'sent') {
            self::assertNull($e, "$id: " . self::describe($e));
            self::assertNotSame([], $sent);
            foreach ($sent as [$method, $path, $auth]) {
                self::assertSame('Bearer ' . self::table()[$id][0], $auth, "$id $method $path");
            }

            return;
        }
        // 버전은 설정이 정해 준다(`adminServerVersion`) — 감지가 없으니 부여의 실패가 감싸이지 않고 그대로 raw() 에 닿는다.
        self::assertInstanceOf(\Throwable::class, $e, "$id: " . self::describe($e));
        self::assertNotInstanceOf(VersionDetectionException::class, $e, "$id: " . self::describe($e));
        $cause = $e;
        if (\in_array($expect, ['grammar', 'json', 'jwt'], true)) {   // 셋 다 부여 미들웨어의 거부다
            self::assertInstanceOf(RequestException::class, $cause, "$id: " . self::describe($cause));
            self::assertSame(self::refusal($expect), $cause->getMessage(), $id);
            self::assertFalse($cause->hasResponse(), "$id: 받은 본문(토큰을 담는다)을 달지 않는다");
            self::assertNull($cause->getPrevious(), $id);
        }
        self::assertQuotesNoToken($id, $e, false);
        self::assertSame([], $sent, "$id: admin 요청은 나가지 않는다");
    }

    /** (c) 술어 자체 — 다듬은 값 또는 null. */
    #[DataProvider('ids')]
    public function testThePredicate(string $id): void
    {
        [$token, , $want] = self::table()[$id];
        self::assertSame($want, BearerToken::sendable($token), $id);
    }

    /**
     * (c) `ClientCredentialsTokenProvider` 는 자기 캐시를 가진다 — 문법 밖 토큰은 캐시 전에 거부하고(`KeycloakAuthError`, 다음 호출이
     * 다시 묻는다), 문법 안 토큰은 다듬은 값으로 캐시해 돌려준다. 이 레인은 JWT 를 파싱하지 않는다(plain·pad 도 그대로 나간다).
     */
    #[DataProvider('ids')]
    public function testTheTokenProviderCachesOnlyATokenUnderTheGrammar(string $id): void
    {
        [, , $want] = self::table()[$id];
        $http = new class () implements ClientInterface {
            public int $calls = 0;
            public string $body = '';

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                $this->calls++;

                return new Response(200, ['Content-Type' => 'application/json'], $this->body);
            }
        };
        $http->body = self::body($id);
        $f = new HttpFactory();
        $cfg = new KeycloakConfig(serverUrl: 'http://kc.test', realm: 'r', clientId: 'c', clientSecret: 'bg-client-secret');
        $provider = new ClientCredentialsTokenProvider($cfg, new OidcEndpoints($cfg), $http, $f, $f);

        foreach (['first', 'second'] as $attempt) {
            $got = null;
            $e = self::thrown(static function () use ($provider, &$got): void {
                $got = $provider->getToken();
            });
            if ($want !== null) {
                self::assertNull($e, "$id $attempt: " . self::describe($e));
                self::assertSame($want, $got, "$id $attempt");
                continue;
            }
            self::assertInstanceOf(KeycloakAuthError::class, $e, "$id $attempt: " . self::describe($e));
            $message = match ($id) {
                'empty' => 'token response has no usable access_token',   // TokenSet 이 먼저 거부한다(오늘의 계약)
                'invalid-utf8' => 'client-credentials failed',             // json_decode 가 먼저 거부한다(오늘의 계약)
                default => self::PROVIDER_REFUSED,
            };
            self::assertSame($message, $e->getMessage(), "$id $attempt");
            self::assertQuotesNoToken($id, $e, true);
        }
        self::assertSame($want === null ? 2 : 1, $http->calls, "$id: 거부한 토큰은 캐시되지 않는다 · 받은 토큰은 캐시된다");
    }

    private static function config(): KeycloakConfig
    {
        return new KeycloakConfig('http://127.0.0.1:' . self::$port, 'r', 'c', 'bg-client-secret', readTimeout: 10.0);
    }

    /** 가짜 IdP 의 토큰 응답을 그 칸의 본문으로 바꾸고 요청 기록을 비운다. */
    private static function serve(string $id): void
    {
        file_put_contents(self::$dir . '/state.json', json_encode(['body_hex' => bin2hex($id === '' ? '{}' : self::body($id))], JSON_THROW_ON_ERROR));
        @unlink(self::$dir . '/requests.log');
    }

    /** 토큰 엔드포인트가 이 상태 · 형식 · 본문 바이트를 그대로 내게 하고 요청 기록을 비운다. */
    private static function serveRaw(int $status, string $type, string $body): void
    {
        file_put_contents(self::$dir . '/state.json', json_encode(['body_hex' => bin2hex($body), 'status' => $status, 'type' => $type], JSON_THROW_ON_ERROR));
        @unlink(self::$dir . '/requests.log');
    }

    /** 그 칸의 토큰을 그대로 담은 토큰 응답 — 제어 문자·`"`·`\` 만 이스케이프하고 나머지 바이트(잘못된 UTF-8 포함)는 날것이다. */
    private static function body(string $id): string
    {
        $escaped = preg_replace_callback('/[\x00-\x1F"\\\\]/', static fn (array $m): string => sprintf('\u%04x', ord($m[0])), self::table()[$id][0]);
        self::assertIsString($escaped);

        return '{"access_token":"' . $escaped . '","token_type":"Bearer","expires_in":300}';
    }

    /** 실제 HS256 JWS — fschmtt 는 서명은 보지 않고 exp 로 만료를 본다. */
    private static function jwt(): string
    {
        $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
        $head = $b64('{"alg":"HS256","typ":"JWT"}');
        $claims = $b64((string) json_encode(['sub' => 'svc', 'azp' => 'c', 'exp' => time() + 3600]));

        return "$head.$claims." . $b64(hash_hmac('sha256', "$head.$claims", 'bg-signing-key', true));
    }

    /** @return list<array{string, string, ?string}> 가짜 IdP 가 받은 [메서드, 경로, Authorization 값] */
    private static function requests(): array
    {
        $out = [];
        $log = @file(self::$dir . '/requests.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($log === false ? [] : $log as $line) {
            $r = json_decode($line, true);
            if (is_array($r) && is_string($r[0] ?? null) && is_string($r[1] ?? null)) {
                $auth = is_string($r[2] ?? null) ? hex2bin($r[2]) : null;
                $out[] = [$r[0], $r[1], $auth === false ? null : $auth];
            }
        }

        return $out;
    }

    /** @return list<array{string, string, ?string}> admin REST 로 나간 요청 — 토큰 부여는 빼고 */
    private static function adminRequests(): array
    {
        return array_values(array_filter(self::requests(), static fn (array $r): bool => str_starts_with($r[1], '/admin/')));
    }

    private static function tokenRequests(): int
    {
        return count(array_filter(self::requests(), static fn (array $r): bool => str_ends_with($r[1], self::TOKEN_SUFFIX)));
    }

    /**
     * 거부 오류가 토큰을 찍지 않는다 — 전체 토큰·`abc`·주입한 헤더 이름. `$dumps` 면 `(string)`(트레이스 인자 포함)도 본다(SDK 오류).
     * ⚠️ `print_r` 은 보지 않는다 — 트레이스 인자를 따라 PHPUnit 의 객체 그래프를 걸어, 실패가 쌓인 실행에서 메모리 상한을 넘었다(실측).
     * ⚠️ `(string)` 의 파일 경로는 체크아웃 자리라 바늘에서 뺀다 — 경로에 `abc` 가 든 체크아웃(실측: 임시 디렉터리
     * `…\00edb2abcfe618f5\…`)에서 이 시험의 42 칸이 토큰과 무관하게 빨갰다.
     */
    private static function assertQuotesNoToken(string $id, \Throwable $e, bool $dumps): void
    {
        $token = trim(self::table()[$id][0], " \t\r\n");
        $needles = array_filter(['abc', 'X-Evil', $token], static fn (string $n): bool => strlen($n) > 1);
        $texts = [];
        for ($x = $e; $x !== null; $x = $x->getPrevious()) {
            $texts[$x::class . ' message'] = $x->getMessage();
        }
        if ($dumps) {
            $texts['(string)'] = str_replace(\dirname(__DIR__, 3), '<php>', (string) $e);
        }
        foreach ($texts as $how => $text) {
            foreach ($needles as $needle) {
                self::assertStringNotContainsString($needle, $text, "$id: $how 가 토큰을 찍는다");
            }
        }
    }

    private static function thrown(callable $fn): ?\Throwable
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            return $e;
        }

        return null;
    }

    private static function describe(?\Throwable $e): string
    {
        return $e === null ? 'no exception' : $e::class . ': ' . $e->getMessage();
    }
}
