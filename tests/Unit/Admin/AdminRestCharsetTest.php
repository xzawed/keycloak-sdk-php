<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use Fschmtt\Keycloak\Collection\Collection;
use Fschmtt\Keycloak\Representation\Representation;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Admin\AdminClient;
use Xzawed\Keycloak\Admin\ClientsResource;
use Xzawed\Keycloak\Admin\GroupsResource;
use Xzawed\Keycloak\Admin\RealmsResource;
use Xzawed\Keycloak\Admin\RolesResource;
use Xzawed\Keycloak\Admin\UsersResource;
use Xzawed\Keycloak\Exception\KeycloakAdminError;
use Xzawed\Keycloak\Exception\KeycloakException;
use Xzawed\Keycloak\Exception\SanitizedCause;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * An admin facade read decodes a 2xx JSON body as UTF-8 JSON text whatever `charset` the Content-Type names, and never by
 * guessing an encoding from the bytes (registry `ruby-admin-rest-charset` — python and ruby are the reference lanes). RFC
 * 8259 §8.1: JSON exchanged between systems is UTF-8; §11: `application/json` defines no `charset` parameter. A body that is
 * not UTF-8 JSON text — UTF-16 (either order), a leading EF BB BF, bytes that are not UTF-8, a 0x00 byte — fails exactly
 * like a 2xx body `not json`, wherever in the body those bytes sit: inside a member the representation does not bind too.
 *
 * The control `not json` is measured per surface first and every refused cell must equal it (class, message, code). No
 * message in the cause chain may quote the body. `raw()` is fschmtt itself — the facade delegates to the same
 * `QueryExecutor` (Symfony `JsonDecode`, i.e. `json_decode`), so it is not a different reader and has no column here.
 *
 * The fake IdP is the `php -S` router of `AdminBearerGrammarTest` (`KeycloakClient::create()` builds its own Guzzle, so there
 * is no handler to inject); its `admin_hex` · `admin_type` · `admin_status` answer every admin GET with exactly those bytes
 * (`admin_type` null: no Content-Type) at that status.
 *
 * Batch v adds the media type and the empty body: the body is used only when the Content-Type is `application/json` by the
 * token-response judge (`TokenContentType::isJson` on the joined header value — a comma anywhere is not, the text before the
 * first `;` trimmed of SP · HTAB, ASCII case ignored; no header is not) and the body is not empty or whitespace only (RFC 8259
 * §2: `JSON-text = ws value ws`). Those cells hold `v-marker` in the bound member and compare with the same `not json`
 * control. A 204 holds no content (RFC 9110 §15.3.5), so a facade read answered 204 is that same error, with or without a
 * Content-Type.
 *
 * Batch w adds the top-level shape, on every one of the eleven facade reads (`reads()` — a guard below keeps it complete): a
 * list read uses an `application/json` body only when its top-level value is a JSON array, a get read only when it is a
 * JSON object. Any other top-level value (`null` included) is the same `not json` error, compared with the control on the
 * same read (class, message, code, admin status). Keycloak 26.6 answers all eleven with that shape; fschmtt maps any value
 * into a representation or collection (a string read as a get → an empty User · an object read as a list → a collection of
 * empty Users). A body that is no JSON text — the control `not json` itself — still reaches fschmtt's decoder, as on main.
 *
 * Registry admin-list-element-shape-divergent adds the elements: a list read uses the array only when every element is a
 * JSON object (`{}` is, `[]` is not) — any other element is that same `not json` error. On main 66ff862a fschmtt read
 * `null` · `1` · a string · `true` · `[]` as an element into an empty representation.
 */
final class AdminRestCharsetTest extends TestCase
{
    /** A JWT fschmtt's parser (lcobucci) reads — the nine lanes' token (`AdminGrantContentTypeTest`). */
    private const TOKEN = '{"access_token":"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJleHAiOjQxMDI0NDQ4MDB9.c2ln","token_type":"Bearer","expires_in":300}';
    private const JSON = 'application/json';
    /** U+00E9 in UTF-8 — the letter a charset-following decoder changes (`Ã©` in latin-1). Built from bytes, no escape. */
    private const E_ACUTE = "\xC3\xA9";
    /** 0xC3 opens a two-byte UTF-8 sequence that 0x28 cannot end. */
    private const BAD = "\xC3\x28";
    private const BOM = "\xEF\xBB\xBF";
    private const NUL = "\x00";
    /** The marker the batch v bodies hold in the bound member — read back when used, quoted by no error. */
    private const MARKER = 'v-marker';
    /** The marker the batch w bodies hold — read back when used, quoted by no error. */
    private const W_MARKER = 'w-marker';
    /** Fragments of the bodies served here — none may appear in a message of the cause chain. */
    private const BODY_FRAGMENTS = ['"id"', 'username', '"name"', 'alice', '"zz"', 'not json', "\xC3", self::NUL, self::BOM, self::MARKER, self::W_MARKER];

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
        self::$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'arc-idp-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir(self::$dir));
        self::serve(self::JSON, '[]');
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
     * surface → [admin path, list?, id, bound member, the call — it returns [items read, the bound member's value]].
     *
     * @return array<string, array{string, bool, string, string, \Closure(AdminClient): array{int, ?string}}>
     */
    private static function surfaces(): array
    {
        return [
            'users.search (a list)' => ['/admin/realms/r/users', true, 'u1', 'username', static function (AdminClient $a): array {
                $found = $a->users()->search();

                return [$found->count(), $found->first()?->getUsername()];
            }],
            'users.get (an object)' => ['/admin/realms/r/users/u1', false, 'u1', 'username', static fn (AdminClient $a): array => [1, $a->users()->get('u1')->getUsername()]],
            'groups.get (an object)' => ['/admin/realms/r/groups/g1', false, 'g1', 'name', static fn (AdminClient $a): array => [1, $a->groups()->get('g1')->getName()]],
        ];
    }

    /**
     * Batch w — the eleven facade reads, named as the facade names them: read → [admin path, list?, the call — it returns
     * [items read, the (first) item's id]]. `users.findByUsername` reads the users list; two answers are its conflict, so
     * the used cells holding two elements skip it (`elementUsedRows`).
     *
     * @return array<string, array{string, bool, \Closure(AdminClient): array{int, ?string}}>
     */
    private static function reads(): array
    {
        return [
            'users.search' => ['/admin/realms/r/users', true, static fn (AdminClient $a): array => self::listed($a->users()->search())],
            'users.get' => ['/admin/realms/r/users/u1', false, static fn (AdminClient $a): array => [1, self::idOf($a->users()->get('u1'))]],
            'users.findByUsername' => ['/admin/realms/r/users', true, static function (AdminClient $a): array {
                $user = $a->users()->findByUsername('u1');

                return [$user === null ? 0 : 1, self::idOf($user)];
            }],
            'clients.all' => ['/admin/realms/r/clients', true, static fn (AdminClient $a): array => self::listed($a->clients()->all())],
            'clients.get' => ['/admin/realms/r/clients/c1', false, static fn (AdminClient $a): array => [1, self::idOf($a->clients()->get('c1'))]],
            'realms.all' => ['/admin/realms', true, static fn (AdminClient $a): array => self::listed($a->realms()->all())],
            'realms.get' => ['/admin/realms/r2', false, static fn (AdminClient $a): array => [1, self::idOf($a->realms()->get('r2'))]],
            'roles.all' => ['/admin/realms/r/roles', true, static fn (AdminClient $a): array => self::listed($a->roles()->all())],
            'roles.get' => ['/admin/realms/r/roles/role1', false, static fn (AdminClient $a): array => [1, self::idOf($a->roles()->get('role1'))]],
            'groups.all' => ['/admin/realms/r/groups', true, static fn (AdminClient $a): array => self::listed($a->groups()->all())],
            'groups.get' => ['/admin/realms/r/groups/g1', false, static fn (AdminClient $a): array => [1, self::idOf($a->groups()->get('g1'))]],
        ];
    }

    /**
     * @template T of Representation
     * @param Collection<T> $found
     * @return array{int, ?string}
     */
    private static function listed(Collection $found): array
    {
        return [$found->count(), self::idOf($found->first())];
    }

    /** The `id` the representation holds — Role declares no `getId()`, so it is read the same way for all five. */
    private static function idOf(?Representation $item): ?string
    {
        $id = $item?->jsonSerialize()['id'] ?? null;

        return \is_string($id) ? $id : null;
    }

    /** The surface's JSON text in UTF-8 — its bound member holds `$value`, `$extra` follows it inside the object. */
    private static function text(string $surface, string $value, string $extra = ''): string
    {
        [, $list, $id, $member] = self::surfaces()[$surface];
        $object = '{"id":"' . $id . '","' . $member . '":"' . $value . '"' . $extra . '}';

        return $list ? '[' . $object . ']' : $object;
    }

    /** UTF-16 (no BOM) of a UTF-8 text whose characters are all below U+0800 — the texts here are ASCII and `é`. */
    private static function utf16(string $utf8, bool $little): string
    {
        self::assertNotFalse(preg_match_all('/./su', $utf8, $chars), 'the text is UTF-8');
        $out = '';
        foreach ($chars[0] as $c) {
            self::assertLessThanOrEqual(2, \strlen($c), 'a character below U+0800');
            $cp = \strlen($c) === 1 ? \ord($c) : ((\ord($c[0]) & 0x1F) << 6) | (\ord($c[1]) & 0x3F);
            $out .= $little ? \chr($cp & 0xFF) . \chr($cp >> 8) : \chr($cp >> 8) . \chr($cp & 0xFF);
        }

        return $out;
    }

    /**
     * cell → [Content-Type, the body for a surface] — the bound member's value (`é`) is read as U+00E9.
     *
     * @return array<string, array{string, \Closure(string): string}>
     */
    private static function usedCells(): array
    {
        $utf8 = static fn (string $s): string => self::text($s, self::E_ACUTE);

        return [
            'n1 charset=utf-16 over UTF-8' => [self::JSON . '; charset=utf-16', $utf8],
            'n3 charset=utf-32 over UTF-8' => [self::JSON . '; charset=utf-32', $utf8],
            'n9 charset=iso-8859-1 over UTF-8' => [self::JSON . '; charset=iso-8859-1', $utf8],
            'charset=utf-16le over UTF-8' => [self::JSON . '; charset=utf-16le', $utf8],
            'control: no charset, UTF-8' => [self::JSON, $utf8],
            'control: charset=utf-8' => [self::JSON . '; charset=utf-8', $utf8],
        ];
    }

    /**
     * cell → [Content-Type, the body for a surface] — the lane's error for a 2xx body `not json`.
     *
     * @return array<string, array{string, \Closure(string): string}>
     */
    private static function refusedCells(): array
    {
        $le = static fn (string $s): string => self::utf16(self::text($s, self::E_ACUTE), true);
        $be = static fn (string $s): string => self::utf16(self::text($s, self::E_ACUTE), false);

        return [
            'n2 charset=utf-16le over UTF-16LE' => [self::JSON . '; charset=utf-16le', $le],
            'n4 no charset over UTF-16LE' => [self::JSON, $le],
            'n7 no charset over UTF-16BE' => [self::JSON, $be],
            'charset=utf-16be over UTF-16BE' => [self::JSON . '; charset=utf-16be', $be],
            'n5 a leading UTF-8 BOM' => [self::JSON, static fn (string $s): string => self::BOM . self::text($s, self::E_ACUTE)],
            'n6 bytes that are not UTF-8 in the bound member' => [self::JSON, static fn (string $s): string => self::text($s, self::BAD)],
            'bytes that are not UTF-8 in a member the type does not bind' =>
                [self::JSON, static fn (string $s): string => self::text($s, 'alice', ',"zz":"' . self::BAD . '"')],
            'one 0x00 inside the bound string value' => [self::JSON, static fn (string $s): string => self::text($s, 'a' . self::NUL . 'b')],
            'one 0x00 inside a string the type does not bind' =>
                [self::JSON, static fn (string $s): string => self::text($s, 'alice', ',"zz":"a' . self::NUL . 'b"')],
            'control: not json' => [self::JSON, static fn (string $s): string => 'not json'],
        ];
    }

    /**
     * cell → Content-Type (null: no header) — perfect JSON under a media type that is not `application/json`.
     *
     * @return array<string, ?string>
     */
    private static function mediaRefusedCells(): array
    {
        return [
            'text/plain' => 'text/plain',
            'text/plain; charset=utf-8' => 'text/plain; charset=utf-8',
            'no Content-Type header' => null,
            'application/problem+json' => 'application/problem+json',
            'application/jsonx' => 'application/jsonx',
            'application/json, text/plain (one line)' => 'application/json, text/plain',
        ];
    }

    /**
     * cell → Content-Type the judge takes as `application/json` — the value (`v-marker`) is returned.
     *
     * @return array<string, string>
     */
    private static function mediaUsedCells(): array
    {
        return [
            'APPLICATION/JSON' => 'APPLICATION/JSON',
            'application/json ;charset=utf-8' => 'application/json ;charset=utf-8',
        ];
    }

    /**
     * cell → an `application/json` body that is no JSON text.
     *
     * @return array<string, string>
     */
    private static function emptyCells(): array
    {
        return [
            'a 0-byte body (Content-Length: 0)' => '',
            'a whitespace-only body' => " \t\r\n ",
        ];
    }

    /**
     * cell → Content-Type (null: no header) of a 204 — it cannot contain content (RFC 9110 §15.3.5), so no JSON text.
     *
     * @return array<string, ?string>
     */
    private static function noContentCells(): array
    {
        return [
            '204 with Content-Type application/json' => self::JSON,
            '204 with no Content-Type' => null,
        ];
    }

    /**
     * Batch w — cell → an `application/json` body whose top-level value is not the shape of a list read (`$list`) or of a get
     * read.
     *
     * @return array<string, string>
     */
    private static function shapeRefusedCells(bool $list): array
    {
        $marker = '{"id":"' . self::W_MARKER . '"}';

        return $list ? [
            'null' => 'null',
            'an empty object' => '{}',
            'an object holding the marker' => $marker,
            'a string' => '"' . self::W_MARKER . '"',
            'a number' => '0',
            'true' => 'true',
        ] : [
            'null' => 'null',
            'an empty array' => '[]',
            'an array holding the marker' => '[' . $marker . ']',
            'a string' => '"' . self::W_MARKER . '"',
            'a number' => '0',
            'false' => 'false',
        ];
    }

    /**
     * Batch w — cell → [an `application/json` body of the read's shape, what the read returns].
     *
     * @return array<string, array{string, array{int, ?string}}>
     */
    private static function shapeUsedCells(bool $list): array
    {
        $marker = '{"id":"' . self::W_MARKER . '"}';

        return $list ? [
            'control: an empty array' => ['[]', [0, null]],
            'control: an array holding the marker' => ['[' . $marker . ']', [1, self::W_MARKER]],
        ] : [
            'control: an empty object' => ['{}', [1, null]],
            'control: an object holding the marker' => [$marker, [1, self::W_MARKER]],
        ];
    }

    /**
     * Registry admin-list-element-shape-divergent — cell → an `application/json` body of a list read whose top level is an
     * array holding an element that is not a JSON object.
     *
     * @return array<string, string>
     */
    private static function elementRefusedCells(): array
    {
        $marker = '{"id":"' . self::W_MARKER . '"}';

        return [
            '[null]' => '[null]',
            '[1]' => '[1]',
            '[string]' => '["' . self::W_MARKER . '"]',
            '[true]' => '[true]',
            '[false]' => '[false]',
            '[[]]' => '[[]]',
            '[[object]]' => '[[' . $marker . ']]',
            'an object, then null' => '[' . $marker . ',null]',
            'an object, then an empty array' => '[{},[]]',
        ];
    }

    /**
     * Registry admin-list-element-shape-divergent — cell → [an `application/json` array of JSON objects, what the list read
     * returns].
     *
     * @return array<string, array{string, array{int, ?string}}>
     */
    private static function elementUsedCells(): array
    {
        return [
            '[{}]' => ['[{}]', [1, null]],
            '[{w-marker: 1}]' => ['[{"' . self::W_MARKER . '":1}]', [1, null]],
            'two objects' => ['[{"id":"' . self::W_MARKER . '"},{}]', [2, self::W_MARKER]],
            'whitespace around' => [" [ {} ,\n{} ] ", [2, null]],
        ];
    }

    /**
     * @param list<string> $cells
     * @return array<string, array{string, string}> list read, cell
     */
    private static function listRows(array $cells): array
    {
        $rows = [];
        foreach (self::reads() as $read => [, $list]) {
            foreach ($list ? $cells : [] as $cell) {
                $rows["$read · $cell"] = [$read, $cell];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string}> */
    public static function elementRefusedRows(): array
    {
        return self::listRows(array_keys(self::elementRefusedCells()));
    }

    /** @return array<string, array{string, string}> */
    public static function elementUsedRows(): array
    {
        // `users.findByUsername` takes one user at most — two are its conflict (`UsersFindByUsernameTest`), not a list it reads.
        return array_filter(
            self::listRows(array_keys(self::elementUsedCells())),
            static fn (array $row): bool => $row[0] !== 'users.findByUsername' || self::elementUsedCells()[$row[1]][1][0] < 2,
        );
    }

    /** @return array<string, array{string, string}> read, cell — every read with every cell of its kind */
    public static function shapeRefusedRows(): array
    {
        $rows = [];
        foreach (self::reads() as $read => [, $list]) {
            foreach (array_keys(self::shapeRefusedCells($list)) as $cell) {
                $rows["$read · $cell"] = [$read, $cell];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string}> */
    public static function shapeUsedRows(): array
    {
        $rows = [];
        foreach (self::reads() as $read => [, $list]) {
            foreach (array_keys(self::shapeUsedCells($list)) as $cell) {
                $rows["$read · $cell"] = [$read, $cell];
            }
        }

        return $rows;
    }

    /** @return array<string, array{string, string}> surface, cell — only names go in, a body would ride in the trace args */
    public static function usedRows(): array
    {
        return self::rows(array_keys(self::usedCells()));
    }

    /** @return array<string, array{string, string}> */
    public static function refusedRows(): array
    {
        return self::rows(array_keys(self::refusedCells()));
    }

    /** @return array<string, array{string, string}> */
    public static function mediaRefusedRows(): array
    {
        return self::rows(array_keys(self::mediaRefusedCells()));
    }

    /** @return array<string, array{string, string}> */
    public static function mediaUsedRows(): array
    {
        return self::rows(array_keys(self::mediaUsedCells()));
    }

    /** @return array<string, array{string, string}> */
    public static function emptyRows(): array
    {
        return self::rows(array_keys(self::emptyCells()));
    }

    /** @return array<string, array{string, string}> */
    public static function noContentRows(): array
    {
        return self::rows(array_keys(self::noContentCells()));
    }

    /**
     * @param list<string> $cells
     * @return array<string, array{string, string}>
     */
    private static function rows(array $cells): array
    {
        $rows = [];
        foreach (array_keys(self::surfaces()) as $surface) {
            foreach ($cells as $cell) {
                $rows["$surface · $cell"] = [$surface, $cell];
            }
        }

        return $rows;
    }

    #[DataProvider('usedRows')]
    public function testAdminRestCharsetUtf8BodyIsUsedWhateverTheCharset(string $surface, string $cell): void
    {
        [$type, $body] = self::usedCells()[$cell];
        [$result, $error] = self::outcome($surface, $type, $body($surface));

        self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
        // U+00E9 as UTF-8 — not `Ã©` (C3 83 C2 A9), not a replacement character.
        self::assertSame([1, self::E_ACUTE], $result, bin2hex($result[1] ?? ''));
    }

    #[DataProvider('refusedRows')]
    public function testAdminRestCharsetBodyNotUtf8JsonIsTheNotJsonError(string $surface, string $cell): void
    {
        [$type, $body] = self::refusedCells()[$cell];
        self::assertRefusedLikeNotJson($surface, $type, $body($surface));
    }

    #[DataProvider('mediaRefusedRows')]
    public function testAdminRestCharsetMediaTypeNotApplicationJsonIsTheNotJsonError(string $surface, string $cell): void
    {
        self::assertRefusedLikeNotJson($surface, self::mediaRefusedCells()[$cell], self::text($surface, self::MARKER));
    }

    #[DataProvider('mediaUsedRows')]
    public function testAdminRestCharsetApplicationJsonMediaTypeIsUsed(string $surface, string $cell): void
    {
        [$result, $error] = self::outcome($surface, self::mediaUsedCells()[$cell], self::text($surface, self::MARKER));

        self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
        self::assertSame([1, self::MARKER], $result);
    }

    #[DataProvider('emptyRows')]
    public function testAdminRestCharsetEmptyBodyIsTheNotJsonError(string $surface, string $cell): void
    {
        self::assertRefusedLikeNotJson($surface, self::JSON, self::emptyCells()[$cell]);
    }

    #[DataProvider('noContentRows')]
    public function testAdminRestCharset204IsTheNotJsonError(string $surface, string $cell): void
    {
        self::assertRefusedLikeNotJson($surface, self::noContentCells()[$cell], '', 204);
    }

    #[DataProvider('shapeRefusedRows')]
    public function testAdminRestCharsetTopLevelValueNotTheReadsShapeIsTheNotJsonError(string $read, string $cell): void
    {
        self::assertRefusedLikeNotJson($read, self::JSON, self::shapeRefusedCells(self::reads()[$read][1])[$cell]);
    }

    #[DataProvider('shapeUsedRows')]
    public function testAdminRestCharsetTopLevelValueOfTheReadsShapeIsUsed(string $read, string $cell): void
    {
        [$body, $expected] = self::shapeUsedCells(self::reads()[$read][1])[$cell];
        [$result, $error] = self::outcome($read, self::JSON, $body);

        self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
        self::assertSame($expected, $result);
    }

    /**
     * Every element of a list read's array is a JSON object — else the same error as a 2xx body `not json` on that read
     * (class, message, code, admin status), with the same cause policy (a sanitized copy, quoting no body). Measured on main
     * 66ff862a: all five list reads returned a collection for every cell (`[1, null]` — fschmtt read each element as an
     * empty representation).
     */
    #[DataProvider('elementRefusedRows')]
    public function testAdminRestCharsetListElementNotAnObjectIsTheNotJsonError(string $read, string $cell): void
    {
        self::assertRefusedLikeNotJson($read, self::JSON, self::elementRefusedCells()[$cell]);
        // The cause policy of `not json` (pinned by testAdminRestCharsetNoJsonTextIsMainsDecoderErrorOnEveryRead): a
        // sanitized copy, never the original.
        [, $error] = self::outcome($read, self::JSON, self::elementRefusedCells()[$cell]);
        self::assertNotNull($error);
        $previous = $error->getPrevious();
        self::assertSame(SanitizedCause::class, $previous === null ? null : $previous::class);
    }

    #[DataProvider('elementUsedRows')]
    public function testAdminRestCharsetListOfObjectsIsUsed(string $read, string $cell): void
    {
        [$body, $expected] = self::elementUsedCells()[$cell];
        [$result, $error] = self::outcome($read, self::JSON, $body);

        self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
        self::assertSame($expected, $result);
    }

    /**
     * The shape table holds every facade read — a public method of the five resources that returns a representation or a
     * collection. `import` is not a read: it is a write (POST) whose re-GET hands the created representation back.
     */
    public function testAdminRestCharsetShapeTableHoldsEveryFacadeRead(): void
    {
        $found = [];
        $resources = ['users' => UsersResource::class, 'clients' => ClientsResource::class, 'realms' => RealmsResource::class, 'roles' => RolesResource::class, 'groups' => GroupsResource::class];
        foreach ($resources as $name => $class) {
            foreach ((new \ReflectionClass($class))->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
                $type = $method->getReturnType();
                $returned = $type instanceof \ReflectionNamedType ? $type->getName() : '';
                if ($method->getName() !== 'import' && (is_a($returned, Representation::class, true) || is_a($returned, Collection::class, true))) {
                    $found[] = "$name." . $method->getName();
                }
            }
        }
        sort($found);
        $table = array_keys(self::reads());
        sort($table);

        self::assertSame($found, $table);
        self::assertCount(11, $table);
    }

    /**
     * Batch w — cell → an `application/json` body that is no JSON text, whatever its first byte: the shape check leaves it to
     * fschmtt's decoder.
     *
     * @return array<string, string>
     */
    private static function noJsonTextCells(): array
    {
        return [
            'control: not json' => 'not json',
            'an array opening, then no JSON' => '[x',
            'an object opening, then no JSON' => '{x',
            'a truncated array' => '[{"id":"' . self::W_MARKER . '"}',
            'a truncated object' => '{"id":"' . self::W_MARKER . '"',
        ];
    }

    /** @return array<string, array{string, string}> read, cell */
    public static function noJsonTextRows(): array
    {
        $rows = [];
        foreach (array_keys(self::reads()) as $read) {
            foreach (array_keys(self::noJsonTextCells()) as $cell) {
                $rows["$read · $cell"] = [$read, $cell];
            }
        }

        return $rows;
    }

    /**
     * A body that is no JSON text — the `not json` control itself — is not changed by the shape check: it still reaches
     * fschmtt's decoder, as on main. The tuple is a literal measured on main 2c48156a (all ten reads × these five bodies gave
     * it): the class, message, code and admin status of the SDK error, and its `getPrevious()` — the sanitized copy of
     * fschmtt's (Symfony serializer) decode failure.
     */
    #[DataProvider('noJsonTextRows')]
    public function testAdminRestCharsetNoJsonTextIsMainsDecoderErrorOnEveryRead(string $read, string $cell): void
    {
        [$result, $error] = self::outcome($read, self::JSON, self::noJsonTextCells()[$cell]);

        self::assertNotNull($error, 'used: ' . json_encode($result));
        $previous = $error->getPrevious();
        self::assertSame(
            [
                KeycloakAdminError::class,
                'admin request failed unexpectedly',
                0,
                null,
                SanitizedCause::class,
                'Symfony\Component\Serializer\Exception\NotEncodableValueException: (message withheld: thrown outside the audited libraries)',
            ],
            [$error::class, $error->getMessage(), $error->getCode(), self::statusOf($error), $previous === null ? null : $previous::class, $previous?->getMessage()],
        );
    }

    /**
     * The pinned comparison rule — on this surface, the `not json` control first, then the cell, answered `$status`, must give
     * the same error (class, message, code, admin status), quoting no body.
     */
    private static function assertRefusedLikeNotJson(string $surface, ?string $type, string $body, int $status = 200): void
    {
        [, $notJson] = self::outcome($surface, self::JSON, 'not json');
        self::assertInstanceOf(KeycloakException::class, $notJson, "the control: a 2xx body `not json` fails on $surface");
        self::assertQuotesNoBody($notJson);

        [$result, $error] = self::outcome($surface, $type, $body, $status);

        self::assertNotNull($error, 'used: ' . json_encode($result, JSON_INVALID_UTF8_SUBSTITUTE));
        self::assertSame(
            [$notJson::class, $notJson->getMessage(), $notJson->getCode(), self::statusOf($notJson)],
            [$error::class, $error->getMessage(), $error->getCode(), self::statusOf($error)],
            'the same error as a 2xx body `not json`',
        );
        self::assertQuotesNoBody($error);
    }

    /** The admin status an SDK error carries — `KeycloakAdminError::getStatusCode()`; other classes carry none. */
    private static function statusOf(KeycloakException $e): int|string|null
    {
        return $e instanceof KeycloakAdminError ? $e->getStatusCode() : 'no admin status';
    }

    /**
     * One facade call on a new client against the fake whose admin GETs answer `$status` with `$type` (null: no Content-Type)
     * and `$body` — [the value it read, null] or [null, the SDK exception]. The admin GET must have gone out (else the error
     * is not this body's).
     *
     * @return array{?array{int, ?string}, ?KeycloakException}
     */
    private static function outcome(string $surface, ?string $type, string $body, int $status = 200): array
    {
        [$path, $call] = self::target($surface);
        self::serve($type, $body, $status);
        $admin = KeycloakClient::create(new KeycloakConfig('http://127.0.0.1:' . self::$port, 'r', 'c', 's', readTimeout: 10.0))->admin();
        $result = null;
        $error = null;
        try {
            $result = $call($admin);
        } catch (KeycloakException $e) {
            $error = $e;
        }
        self::assertContains($path, self::adminRequests(), 'the admin GET went out');

        return [$result, $error];
    }

    /**
     * [admin path, the call] of a charset surface (`surfaces()`) or a batch w read (`reads()`).
     *
     * @return array{string, \Closure(AdminClient): array{int, ?string}}
     */
    private static function target(string $name): array
    {
        $surfaces = self::surfaces();
        if (isset($surfaces[$name])) {
            return [$surfaces[$name][0], $surfaces[$name][4]];
        }
        [$path, , $call] = self::reads()[$name];

        return [$path, $call];
    }

    /**
     * Token grants as `TOKEN`; every admin GET answers `$status` with exactly this Content-Type (null: none) and body. The log
     * is cleared.
     */
    private static function serve(?string $type, string $body, int $status = 200): void
    {
        file_put_contents(self::$dir . '/state.json', json_encode([
            'body_hex' => bin2hex(self::TOKEN),
            'admin_hex' => bin2hex($body),
            'admin_type' => $type,
            'admin_status' => $status,
        ], JSON_THROW_ON_ERROR));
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

    /** No message of the cause chain holds a fragment of a body served here. */
    private static function assertQuotesNoBody(\Throwable $e): void
    {
        for ($x = $e, $i = 0; $x !== null && $i < 10; $x = $x->getPrevious(), $i++) {
            foreach (self::BODY_FRAGMENTS as $fragment) {
                self::assertFalse(
                    str_contains($x->getMessage(), $fragment),
                    'the message of ' . $x::class . ' quotes the body (' . bin2hex($fragment) . ')',
                );
            }
        }
    }
}
