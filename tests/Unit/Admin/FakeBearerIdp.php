<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use Xzawed\Keycloak\Admin\AdminClient;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * The `php -S` fake Keycloak of `AdminBearerGrammarTest` (`Fixtures/bearer-idp-router.php`) for a test class — started once
 * per class. `serve()` sets what the token endpoint and every admin GET answer; `requests()` reads back what arrived.
 */
trait FakeBearerIdp
{
    private static string $dir = '';
    private static int $port = 0;
    /** @var resource|null */
    private static $proc = null;

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($sock, "no free port: $errstr");
        $name = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        self::$port = (int) substr($name, (int) strrpos($name, ':') + 1);
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'fbi-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::serve(self::jwt('a'), 200, '[]');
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
     * A JWT fschmtt's parser (lcobucci) reads — far from expiry unless `$exp` says otherwise; `$jti` tells one grant's token
     * from another's.
     *
     * @return non-empty-string
     */
    private static function jwt(string $jti, int $exp = 4102444800): string
    {
        $payload = rtrim(strtr(base64_encode('{"exp":' . $exp . ',"jti":"' . $jti . '"}'), '+/', '-_'), '=');

        return 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.' . $payload . '.c2ln';
    }

    /** The token endpoint mints `$token` (`expires_in` = `$expiresIn`); every admin GET answers `$status` with `$body` (`application/json`). */
    private static function serve(string $token, int $status, string $body, int $expiresIn = 300): void
    {
        file_put_contents(self::$dir . '/state.json', json_encode([
            'body_hex' => bin2hex(json_encode(['access_token' => $token, 'token_type' => 'Bearer', 'expires_in' => $expiresIn], JSON_THROW_ON_ERROR)),
            'admin_hex' => bin2hex($body),
            'admin_type' => 'application/json',
            'admin_status' => $status,
        ], JSON_THROW_ON_ERROR));
    }

    private static function forgetRequests(): void
    {
        @unlink(self::$dir . '/requests.log');
    }

    /** @return list<array{string, string, ?string, string}> [method, path, Authorization value or null, raw query] in order */
    private static function requests(): array
    {
        $out = [];
        $log = @file(self::$dir . '/requests.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($log === false ? [] : $log as $line) {
            $r = json_decode($line, true);
            if (\is_array($r) && \is_string($r[0] ?? null) && \is_string($r[1] ?? null)) {
                $auth = \is_string($r[2] ?? null) ? hex2bin($r[2]) : false;
                $out[] = [$r[0], $r[1], $auth === false ? null : $auth, \is_string($r[3] ?? null) ? $r[3] : ''];
            }
        }

        return $out;
    }

    /** @return list<array{string, string, ?string, string}> the admin REST requests — the grant excluded */
    private static function adminRequests(): array
    {
        return array_values(array_filter(self::requests(), static fn (array $r): bool => str_starts_with($r[1], '/admin/')));
    }

    /**
     * The token grants, in order: [Authorization value or null, the sent form fields].
     *
     * @return list<array{?string, array<int|string, mixed>}>
     */
    private static function grantForms(): array
    {
        $out = [];
        $log = @file(self::$dir . '/requests.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($log === false ? [] : $log as $line) {
            $r = json_decode($line, true);
            if (\is_array($r) && \is_string($r[1] ?? null) && str_ends_with($r[1], '/protocol/openid-connect/token')) {
                $auth = \is_string($r[2] ?? null) ? hex2bin($r[2]) : false;
                parse_str(\is_string($r[4] ?? null) ? (string) hex2bin($r[4]) : '', $form);
                $out[] = [$auth === false ? null : $auth, $form];
            }
        }

        return $out;
    }

    private static function grants(): int
    {
        return \count(array_filter(self::requests(), static fn (array $r): bool => str_ends_with($r[1], '/protocol/openid-connect/token')));
    }

    private static function admin(): AdminClient
    {
        return KeycloakClient::create(new KeycloakConfig('http://127.0.0.1:' . self::$port, 'r', 'c', 's', readTimeout: 10.0))->admin();
    }
}
