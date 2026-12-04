<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * The admin lane's own grant (fschmtt's) follows the token endpoint's Content-Type rule (`TokenContentTypeTest`): an error
 * status and a 200 carrying `error` carry their code whatever the label; any other 200 is a token only when its media type is
 * exactly `application/json` — else `KeycloakAuthError` with no code, its message ending in
 * `token response Content-Type is not application/json`, nothing stored and **no admin request sent**.
 *
 * Measured on main 7d942fe2: a 200 token labelled `text/plain` or `text/html`, or unlabelled, was stored by fschmtt and the
 * admin request went out with it.
 *
 * The fake IdP is the `php -S` router of `AdminBearerGrammarTest` (`KeycloakClient::create()` builds its own Guzzle, so there
 * is no handler to inject). The client secret is code-shaped (`zebrasecretjk`) — an IdP echoing it in `error` gets no code.
 */
final class AdminGrantContentTypeTest extends TestCase
{
    private const SUFFIX = 'token response Content-Type is not application/json';
    private const SECRET = 'zebrasecretjk';
    /** A JWT fschmtt's parser (lcobucci) reads — `{"alg":"none","typ":"JWT"}` · `{"exp":4102444800}` — the nine lanes' token. */
    private const TOKEN = '{"access_token":"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJleHAiOjQxMDI0NDQ4MDB9.c2ln","token_type":"Bearer","expires_in":300}';
    private const CLIENT_ERR = '{"error":"invalid_client"}';
    private const ECHO = '{"error":"zebrasecretjk"}';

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
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'agct-idp-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::serve(200, 'application/json', self::TOKEN);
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

    /**
     * want: `ok`, the code carried, null (no code, the suffix) or `withheld` (no code, the secret shown nowhere).
     *
     * @return array<string, array{int, ?string, string, ?string}> status, Content-Type (null: none), body, want
     */
    private static function cells(): array
    {
        return [
            'g0 200 application/json TOKEN' => [200, 'application/json', self::TOKEN, 'ok'],
            'g3 200 application/json; charset=utf-8 TOKEN' => [200, 'application/json; charset=utf-8', self::TOKEN, 'ok'],
            'g1 200 text/plain TOKEN' => [200, 'text/plain', self::TOKEN, null],
            'g2 200 no header TOKEN' => [200, null, self::TOKEN, null],
            'g4 200 text/html TOKEN' => [200, 'text/html', self::TOKEN, null],
            'g5 200 text/plain invalid_client' => [200, 'text/plain', self::CLIENT_ERR, 'invalid_client'],
            'g6 400 text/plain invalid_client' => [400, 'text/plain', self::CLIENT_ERR, 'invalid_client'],
            'g7 200 text/plain echoed secret' => [200, 'text/plain', self::ECHO, 'withheld'],
            'g8 200 text/plain;charset=application/json TOKEN' => [200, 'text/plain;charset=application/json', self::TOKEN, null],
        ];
    }

    /**
     * Only the cell's name goes in as an argument — a body would ride in the trace args the renderings walk.
     *
     * @return array<string, array{string}>
     */
    public static function rows(): array
    {
        $rows = [];
        foreach (array_keys(self::cells()) as $cell) {
            $rows[$cell] = [$cell];
        }

        return $rows;
    }

    #[DataProvider('rows')]
    public function testAdminGrantContentTypeCell(string $cell): void
    {
        [$status, $type, $body, $want] = self::cells()[$cell];
        self::serve($status, $type, $body);
        $admin = KeycloakClient::create(new KeycloakConfig('http://127.0.0.1:' . self::$port, 'r', 'c', self::SECRET, readTimeout: 10.0))->admin();

        $result = null;
        $error = null;
        try {
            $result = count($admin->users()->search());
        } catch (\Throwable $e) {
            $error = $e;
        }
        $sent = self::adminRequests();

        if ($want === 'ok') {
            self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
            self::assertSame(0, $result);
            self::assertContains('/admin/realms/r/users', $sent, 'the admin request went out');

            return;
        }
        self::assertInstanceOf(KeycloakAuthError::class, $error, $error === null ? 'no exception' : $error::class . ': ' . $error->getMessage());
        self::assertSame([], $sent, 'a refused grant sends no admin request');
        if ($want === 'withheld') {
            self::assertNull($error->oauthError, $error->getMessage());
            self::assertNotRendered($error, self::SECRET);

            return;
        }
        self::assertSame($want, $error->oauthError, $error->getMessage());
        if ($want === null) {
            self::assertStringEndsWith(self::SUFFIX, $error->getMessage());
            self::assertStringNotContainsString('text/', $error->getMessage());
        }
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

    /** ⚠️ Not `assertStringNotContainsString` — its failure exports the whole dump (`OAuthErrorCodeEchoTest`). */
    private static function assertNotRendered(\Throwable $e, string $value): void
    {
        for ($x = $e, $i = 0; $x !== null && $i < 10; $x = $x->getPrevious(), $i++) {
            ob_start();
            var_dump($x);
            $texts = [(string) ob_get_clean(), print_r($x, true), (string) $x, $x->getMessage()];
            foreach ($texts as $n => $text) {
                self::assertFalse(str_contains($text, $value), "rendering #$n of " . $x::class . ' shows the echoed secret');
            }
        }
    }
}
