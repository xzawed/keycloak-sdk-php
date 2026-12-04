<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\AuthClient;
use Xzawed\Keycloak\ClientCredentialsTokenProvider;
use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\Internal\JsonMembers;
use Xzawed\Keycloak\Internal\TokenContentType;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * A token or introspection body in which some JSON object names a member more than once cannot be used (RFC 7493 §2.3 —
 * names compared after unescaping, at any depth, inside arrays too).
 *
 * Measured on main `aa0a5339`: every grant, the provider, introspection and the admin self-grant took such a body — the last
 * value won (`"active":false,…,"active":true` read active, of two `access_token`s the second was used, and the admin request
 * went out with it) — and an error status whose body named `error` twice carried the last one as the OAuth code. The rule:
 *
 * - R1 — at 200 (`application/json`) the body is refused: `KeycloakAuthError`, no code, nothing in it used (the admin
 *   self-grant sends no admin request), the message ending `<token|introspection> response names a member more than once`
 *   and never quoting a name or value. A body that is also not UTF-8 or holds an unpaired surrogate escape fails as that body
 *   alone does (the lane's wording for it, unchanged).
 * - R2 — at an error status a body that cannot be used (a repeated name anywhere, not UTF-8, an unpaired surrogate escape)
 *   carries no OAuth code.
 * - R3 — at 200 a usable JSON object's `error` comes first, then the Content-Type (`application/json` only, whatever the body
 *   is), then the family above.
 * - R4 — a 200 body that is no JSON at all and is not labelled `application/json` ends with the Content-Type suffix on every
 *   lane (the grants said "token endpoint returned unexpected response", the provider "client-credentials failed", the
 *   admin grant "the token response is not JSON").
 *
 * The planted name `zq9name` must not show in any rendering of the error. The admin lane runs on the `php -S` router of
 * `Admin\AdminBearerGrammarTest` (`KeycloakClient::create()` builds its own Guzzle); the others on a mock handler. Only cell
 * names go in as arguments — a body would ride in the trace args the renderings walk.
 */
final class RepeatedMemberNameTest extends TestCase
{
    private const SECRET = 'zebrasecretjk';
    private const PLANTED = 'zq9name';
    /** A JWT fschmtt's parser (lcobucci) reads — the nine lanes' token (`Admin\AdminGrantContentTypeTest`). */
    private const JWT = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJleHAiOjQxMDI0NDQ4MDB9.c2ln';
    /** 0xC3 opens a two-byte UTF-8 sequence that 0x28 cannot end. */
    private const BAD = "\xC3\x28";
    /**
     * The first two bytes of a JSON unicode escape (backslash, `u`), built by concatenation — an escape typed out whole in a
     * tool's input once arrived decoded (the "escaped" cells held plain letters, identical to the plain repeats).
     * `self::U . '0061'` is `a` escaped.
     */
    private const U = '\\' . 'u';
    /** surface → the response kind its message names */
    private const SURFACES = [
        'client_credentials' => 'token',
        'refresh' => 'token',
        'exchange_code' => 'token',
        'provider' => 'token',
        'introspect' => 'introspection',
        'admin' => 'token',
    ];

    private static string $dir = '';
    private static int $port = 0;
    /** @var resource|null */
    private static $proc = null;

    protected function setUp(): void
    {
        ini_set('zend.exception_ignore_args', '0');   // trace args are rendered too (production php.ini collects none)
    }

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "no free port: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rmn-idp-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::serve(200, 'application/json', '{}');
        $env = getenv();
        $env['BG_STATE'] = self::$dir;
        $pipes = [];
        $proc = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . self::$port, __DIR__ . '/Fixtures/bearer-idp-router.php'],
            [0 => ['pipe', 'r'], 1 => ['file', self::$dir . '/server.out', 'a'], 2 => ['file', self::$dir . '/server.err', 'a']],
            $pipes,
            self::$dir,
            $env,
        );
        self::assertIsResource($proc, 'the fake IdP did not start');
        self::$proc = $proc;
        // ⚠️ A fatal error or exit skips tearDownAfterClass — do not leave `php -S` holding the port (AdminBearerGrammarTest).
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
        self::fail('the fake IdP did not come up');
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

    // --- cells -------------------------------------------------------------------------------------------------------------

    /** The members of a body the surface uses — a token, or an active introspection result. */
    private static function base(string $surface): string
    {
        return $surface === 'introspect' ? '"active":true,"sub":"u1"' : '"access_token":"' . self::JWT . '","token_type":"Bearer","expires_in":300';
    }

    /** @return array<string, string> cell → the members of a 200 body that names a member twice */
    private static function refusedCells(string $surface): array
    {
        $base = self::base($surface);
        $own = $surface === 'introspect'
            ? ['"active":false,"sub":"u1","active":true', '"active":false,"sub":"u1","' . self::U . '0061ctive":true']
            : [
                '"access_token":"JA","token_type":"Bearer","expires_in":300,"access_token":"' . self::JWT . '"',
                '"access_token":"JA","token_type":"Bearer","expires_in":300,"' . self::U . '0061ccess_token":"' . self::JWT . '"',
            ];

        return [
            "top level: the lane's own member" => $own[0],
            "top level: the lane's own member, escaped" => $own[1],
            'top level: a planted name' => $base . ',"zq9name":"zq9value","zq9name":2',
            'nested object' => $base . ',"o":{"zq9name":1,"zq9name":2}',
            'object inside an array' => $base . ',"q":[{"a":1},{"zq9name":1,"zq9name":2}]',
            'error then an empty error' => $base . ',"error":"invalid_grant","error":""',
            'an empty error then error' => $base . ',"error":"","error":"invalid_grant"',
            'error twice' => $base . ',"error":"invalid_grant","error":"slow_down"',
            'escaped error beside error' => $base . ',"error":"","' . self::U . '0065rror":"invalid_grant"',
        ];
    }

    /** @return array<string, string> controls (main too) — the same name in different objects is no repeat */
    private static function controlCells(string $surface): array
    {
        $base = self::base($surface);

        return [
            'the same name in different objects' => $base . ',"p":{"a":1},"q":[{"a":2},{"a":3}]',
            "an object naming its parent's name" => $base . ',"a":{"a":1}',
        ];
    }

    /** @return array<string, array{string, string}> cell → [a body failing two checks, the body failing the first alone] */
    private static function orderCells(string $surface): array
    {
        $base = self::base($surface);

        return [
            'not UTF-8 and a repeated name' => ['{' . $base . ',"zq9name":"' . self::BAD . '","zq9name":1}', '{' . $base . ',"x":"' . self::BAD . '"}'],
            'an unpaired surrogate and a repeated name' => ['{' . $base . ',"zq9name":"\ud800","zq9name":1}', '{' . $base . ',"x":"\ud800"}'],
        ];
    }

    /** @return array<string, array{string, ?string}> cell → [error-status body, the code it carries] */
    private static function errorStatusCells(): array
    {
        return [
            'error twice' => ['{"error":"invalid_grant","error":"temporarily_unavailable"}', null],
            'error twice, escaped' => ['{"error":"invalid_grant","' . self::U . '0065rror":"slow_down"}', null],
            'a unique error beside a repeated member' => ['{"error":"invalid_grant","zq9name":1,"zq9name":2}', null],
            'a unique error beside a repeated nested member' => ['{"error":"invalid_grant","o":[{"zq9name":1,"zq9name":2}]}', null],
            'a unique error in a body that is not UTF-8' => ['{"error":"invalid_grant","error_description":"' . self::BAD . '"}', null],
            'a unique error beside an unpaired surrogate escape' => ['{"error":"invalid_grant","error_description":"\ud800"}', null],
            'control: a unique error' => ['{"error":"invalid_grant","p":{"a":1},"q":[{"a":2}]}', 'invalid_grant'],
        ];
    }

    /** @return array<string, string> cell → a 200 body labelled `text/plain` */
    private static function contentTypeCells(string $surface): array
    {
        $base = self::base($surface);

        return [
            'a repeated error' => '{' . $base . ',"error":"","error":"invalid_grant"}',
            'a repeated planted name' => '{' . $base . ',"zq9name":1,"zq9name":2}',
            'not UTF-8' => '{' . $base . ',"x":"' . self::BAD . '"}',
            'not UTF-8 beside an error' => '{"error":"invalid_grant","x":"' . self::BAD . '"}',
            'an unpaired surrogate escape beside an error' => '{"error":"invalid_grant","x":"\ud800"}',
            'not json' => 'not json',
            'an HTML page' => '<html><body>503</body></html>',
        ];
    }

    /**
     * @param \Closure(string): array<string, mixed> $cells
     * @return array<string, array{string, string}> surface × cell names
     */
    private static function bySurface(\Closure $cells): array
    {
        $rows = [];
        foreach (array_keys(self::SURFACES) as $surface) {
            foreach (array_keys($cells($surface)) as $cell) {
                $rows["$surface · $cell"] = [$surface, $cell];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string}> */
    public static function refusedRows(): array
    {
        return self::bySurface(self::refusedCells(...));
    }

    /** @return array<string, array{string, string}> */
    public static function controlRows(): array
    {
        return self::bySurface(self::controlCells(...));
    }

    /** @return array<string, array{string, string}> */
    public static function orderRows(): array
    {
        return self::bySurface(self::orderCells(...));
    }

    /** @return array<string, array{string, string}> */
    public static function contentTypeRows(): array
    {
        return self::bySurface(self::contentTypeCells(...));
    }

    /** @return array<string, array{string, string, int}> */
    public static function errorStatusRows(): array
    {
        $rows = [];
        foreach (array_keys(self::SURFACES) as $surface) {
            foreach (array_keys(self::errorStatusCells()) as $cell) {
                foreach ([400, 201] as $status) {
                    $rows["$surface · $cell · $status"] = [$surface, $cell, $status];
                }
            }
        }

        return $rows;
    }

    /** @return array<string, array{string}> */
    public static function surfaceRows(): array
    {
        $rows = [];
        foreach (array_keys(self::SURFACES) as $surface) {
            $rows[$surface] = [$surface];
        }

        return $rows;
    }

    // --- R1 · R2 · R3 · R4 -------------------------------------------------------------------------------------------------

    #[DataProvider('refusedRows')]
    public function testRepeatedMemberNameAt200IsRefused(string $surface, string $cell): void
    {
        [, $error, $sent] = self::attempt($surface, 200, 'application/json', '{' . self::refusedCells($surface)[$cell] . '}');
        self::assertRefused($error, $sent, self::SURFACES[$surface] . ' response names a member more than once');
    }

    /** Controls — they succeed on main too. */
    #[DataProvider('controlRows')]
    public function testRepeatedMemberNameControlsStillSucceed(string $surface, string $cell): void
    {
        [$result, $error, $sent] = self::attempt($surface, 200, 'application/json', '{' . self::controlCells($surface)[$cell] . '}');
        self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
        if ($surface === 'admin') {
            self::assertSame(0, $result);
            self::assertContains('/admin/realms/r/users', $sent, 'the admin request went out');
        } else {
            self::assertSame($surface === 'introspect' ? true : self::JWT, $result);
        }
    }

    /**
     * A body failing UTF-8 (or holding an unpaired surrogate escape) and naming a member twice fails as the body failing the
     * first check alone does — the same class, code and message, measured on the same lane (controls: main already judged
     * those first).
     */
    #[DataProvider('orderRows')]
    public function testRepeatedMemberNameComesAfterUtf8AndTheSurrogate(string $surface, string $cell): void
    {
        [$both, $first] = self::orderCells($surface)[$cell];
        [, $want] = self::attempt($surface, 200, 'application/json', $first);
        [, $got, $sent] = self::attempt($surface, 200, 'application/json', $both);
        self::assertInstanceOf(KeycloakAuthError::class, $want, $want === null ? 'no exception' : $want::class);
        self::assertInstanceOf(KeycloakAuthError::class, $got, $got === null ? 'no exception' : $got::class);
        self::assertSame([$want->getMessage(), $want->oauthError], [$got->getMessage(), $got->oauthError]);
        self::assertSame([], $sent);
        self::assertNotRendered($got, self::PLANTED);
    }

    /** The lane's error class as before — only the code goes empty. A 201 is an error status too (the success is 200 alone). */
    #[DataProvider('errorStatusRows')]
    public function testRepeatedMemberNameErrorStatusCarriesNoCode(string $surface, string $cell, int $status): void
    {
        [$body, $code] = self::errorStatusCells()[$cell];
        [, $error, $sent] = self::attempt($surface, $status, 'application/json', $body);
        self::assertInstanceOf(KeycloakAuthError::class, $error, $error === null ? 'no exception' : $error::class . ': ' . $error->getMessage());
        self::assertSame($code, $error->oauthError, $error->getMessage());
        self::assertSame([], $sent);
        self::assertNotRendered($error, self::PLANTED);
    }

    /**
     * A 200 `text/plain` is refused for its label whatever the body is — an unusable body names no `error` that counts, and
     * one that is no JSON at all gets the same suffix (R4).
     */
    #[DataProvider('contentTypeRows')]
    public function testRepeatedMemberNameContentTypeComesBeforeTheBody(string $surface, string $cell): void
    {
        [, $error, $sent] = self::attempt($surface, 200, 'text/plain', self::contentTypeCells($surface)[$cell]);
        self::assertRefused($error, $sent, self::SURFACES[$surface] . ' response Content-Type is not application/json');
    }

    /** Control (main too) — a usable JSON object's `error` at 200 is carried whatever the label. */
    #[DataProvider('surfaceRows')]
    public function testRepeatedMemberNameControlAUsableErrorStillComesFirst(string $surface): void
    {
        [, $error, $sent] = self::attempt($surface, 200, 'text/plain', '{"error":"invalid_grant","p":{"a":1},"q":[{"a":2},{"a":3}]}');
        self::assertInstanceOf(KeycloakAuthError::class, $error, $error === null ? 'no exception' : $error::class . ': ' . $error->getMessage());
        self::assertSame('invalid_grant', $error->oauthError, $error->getMessage());
        self::assertSame([], $sent);
    }

    // --- the judgement itself (`Internal\JsonMembers`) ---------------------------------------------------------------------

    /** @return array<string, array{string, bool}> JSON text → does some object in it name a member twice */
    public static function scans(): array
    {
        $deep = str_repeat('[', 600) . str_repeat(']', 600);

        return [
            'top level' => ['{"a":1,"a":2}', true],
            'escaped' => ['{"' . self::U . '0061":1,"a":2}', true],
            'escaped, another name' => ['{"' . self::U . '0061":1,"b":2}', false],
            'nested' => ['{"o":{"a":1,"a":1}}', true],
            'in an array' => ['[1,{"a":1,"b":2,"a":3}]', true],
            'deep in an array' => ['{"a":"x","b":[{"c":1},{"c":2,"c":3}]}', true],
            'after a closed object' => ['{"a":{"b":1},"a":2}', true],
            'numeric names' => ['{"1":1,"01":2,"1":3}', true],
            'an empty name twice' => ['{"":1,"":2}', true],
            'case differs' => ['{"a":1,"A":2,"b":3}', false],
            'a name of its parent' => ['{"a":{"a":1}}', false],
            'the same name in sibling objects' => ['[{"a":1},{"a":2}]', false],
            'different objects' => ['{"p":{"a":1},"q":[{"a":2},{"a":3}]}', false],
            'structure inside a string' => ['{"a":"\"a\":1,{\"a\":2,\"a\":3}","b":"\\\\"}', false],
            'a string value equal to a name' => ['{"a":"a","b":"a"}', false],
            'numeric names that differ' => ['{"1":1,"01":2,"1.0":3}', false],
            'empty array' => ['[]', false],
            'empty object' => ['{}', false],
            'a string' => ['"a"', false],
            'whitespace around' => [" \n{ \"a\" : 1 ,\t\"b\" : [ ] } ", false],
            'not JSON though a repeat is seen' => ['{"a":1,"a":2', false],
            'not json' => ['not json', false],
            'empty' => ['', false],
            'deeper than json_decode reads' => [$deep, false],
        ];
    }

    #[DataProvider('scans')]
    public function testRepeatedMemberNameJudgement(string $json, bool $twice): void
    {
        self::assertSame($twice, JsonMembers::namesAMemberTwice($json));
    }

    public function testRepeatedMemberNameDecodeReadsNoMemberOfSuchABody(): void
    {
        self::assertNull(JsonMembers::decode('{"error":"invalid_grant","error":"slow_down"}'));
        self::assertNull(JsonMembers::decode('{"error":"invalid_grant","o":[{"x":1,"x":2}]}'));
        self::assertSame(['error' => 'invalid_grant', 'p' => ['a' => 1]], JsonMembers::decode('{"error":"invalid_grant","p":{"a":1}}'));
        self::assertSame('a', JsonMembers::decode('"a"'));
        self::assertNull(JsonMembers::decode('not json'));
    }

    /**
     * Control (main too) — the SDK's own media-type check trims SP · HTAB only, so it refuses a trailing VT. Measured on
     * main `aa0a5339` and here: a 200 whose header is `application/json` + 0x0B (cells t1 · u1) is accepted all the same,
     * because Guzzle 7.15.5 trims `" \n\r\t\0\x0B"` off every header line (`CurlFactory` · `Utils::headersFromLines`) before
     * the SDK sees it — the curl and the stream handler hand over the 16 bytes of `application/json`.
     */
    public function testRepeatedMemberNameMediaTypeTrimsSpAndHtabOnly(): void
    {
        self::assertTrue(TokenContentType::isJson(" \tapplication/json ; charset=utf-8"));
        self::assertFalse(TokenContentType::isJson("application/json\x0B"));
        self::assertFalse(TokenContentType::isJson("\x0Capplication/json"));
        self::assertFalse(TokenContentType::isJson("application/json\xA0"));
    }

    // --- harness -----------------------------------------------------------------------------------------------------------

    /**
     * One call on a new client — [result, error, the admin REST requests sent]. ⚠️ `$body` is a sensitive parameter: this
     * frame is in the trace of every error the call raises, and the renderings would find the planted name in its args —
     * the harness's leak, not the SDK's (measured on the RED run).
     *
     * @return array{mixed, ?\Throwable, list<string>}
     */
    private static function attempt(string $surface, int $status, ?string $type, #[\SensitiveParameter] string $body): array
    {
        $result = null;
        $error = null;
        if ($surface === 'admin') {
            self::serve($status, $type, $body);
            try {
                $admin = KeycloakClient::create(new KeycloakConfig('http://127.0.0.1:' . self::$port, 'r', 'c', self::SECRET, readTimeout: 10.0))->admin();
                $result = \count($admin->users()->search());
            } catch (\Throwable $e) {
                $error = $e;
            }

            return [$result, $error, self::adminRequests()];
        }
        $headers = $type === null ? [] : ['Content-Type' => $type];
        $guzzle = new Client(['handler' => HandlerStack::create(new MockHandler([new Response($status, $headers, $body)]))]);
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', clientSecret: self::SECRET);
        $endpoints = new OidcEndpoints($cfg);
        try {
            if ($surface === 'provider') {
                $factory = new HttpFactory();
                $result = (new ClientCredentialsTokenProvider($cfg, $endpoints, $guzzle, $factory, $factory))->getToken();
            } else {
                $validator = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $guzzle, new HttpFactory()));
                $auth = new AuthClient($cfg, $endpoints, $validator, $guzzle);
                $result = match ($surface) {
                    'client_credentials' => $auth->clientCredentialsToken()->accessToken,
                    'refresh' => $auth->refresh('rt-sent')->accessToken,
                    'exchange_code' => $auth->exchangeCode('code-sent', str_repeat('v', 43))->accessToken,
                    default => $auth->introspect('opaque-1')->active,
                };
            }
        } catch (\Throwable $e) {
            $error = $e;
        }

        return [$result, $error, []];
    }

    /**
     * @param list<string> $sent
     * @param non-empty-string $suffix
     */
    private static function assertRefused(?\Throwable $error, array $sent, string $suffix): void
    {
        self::assertInstanceOf(KeycloakAuthError::class, $error, $error === null ? 'no exception' : $error::class . ': ' . $error->getMessage());
        self::assertNull($error->oauthError, $error->getMessage());
        self::assertStringEndsWith($suffix, $error->getMessage());
        self::assertSame([], $sent, 'a refused grant sends no admin request');
        self::assertNotRendered($error, self::PLANTED);
        self::assertNotRendered($error, 'zq9value');
    }

    /** The token endpoint answers with exactly this status, Content-Type (null: none) and body; the request log is cleared. */
    private static function serve(int $status, ?string $type, string $body): void
    {
        file_put_contents(self::$dir . '/state.json', json_encode(['body_hex' => bin2hex($body), 'status' => $status, 'type' => $type], JSON_THROW_ON_ERROR));
        @unlink(self::$dir . '/requests.log');
    }

    /** @return list<string> the paths of the admin REST requests the fake IdP received — the grant excluded */
    private static function adminRequests(): array
    {
        $out = [];
        $log = @file(self::$dir . '/requests.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($log === false ? [] : $log as $line) {
            $r = json_decode($line, true);
            if (\is_array($r) && \is_string($r[1] ?? null) && str_starts_with($r[1], '/admin/')) {
                $out[] = $r[1];
            }
        }

        return $out;
    }

    /**
     * ⚠️ Not `assertStringNotContainsString` — its failure exports the whole dump (`OAuthErrorCodeEchoTest`). ⚠️ Nor the value
     * in the failure message: a failed test keeps its message, the runner frames in the next error's trace reach that test,
     * and `var_dump` follows them — one failure then fails every later rendering check (measured on the RED run).
     */
    private static function assertNotRendered(\Throwable $e, string $value): void
    {
        for ($x = $e, $i = 0; $x !== null && $i < 10; $x = $x->getPrevious(), $i++) {
            ob_start();
            var_dump($x);
            $texts = [(string) ob_get_clean(), print_r($x, true), (string) $x, $x->getMessage()];
            foreach ($texts as $n => $text) {
                self::assertFalse(str_contains($text, $value), "rendering #$n of " . $x::class . ' shows the planted value');
            }
        }
    }
}
