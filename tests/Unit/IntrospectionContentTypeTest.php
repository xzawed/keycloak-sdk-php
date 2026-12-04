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
use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * A 200 introspection response is used only when it is labelled `application/json` — the token endpoint's rule
 * (`TokenContentTypeTest`), applied to `introspect()`.
 *
 * Measured on main 7d942fe2: a 200 introspection answer labelled `text/plain` or `text/html`, or unlabelled, was read as an
 * introspection result. The rule:
 *
 * - I1 — a status other than 200 carries the JSON-object body's `error` under the OAuth-code rule whatever the
 *   `Content-Type`, no header included.
 * - I2 — a 200 whose body is a JSON object with an `error` that is not null or `""` fails like the 400 carrying it, whatever
 *   the `Content-Type`; it is judged before I3, so the code is carried.
 * - I3 — any other 200 is a result only when its media type (the text before the first `;`, trimmed, ASCII case ignored) is
 *   exactly `application/json`; otherwise `KeycloakAuthError` with no code, its message ending in
 *   `introspection response Content-Type is not application/json` — before the body is read, so a body that is no JSON at
 *   all (form-encoded) is refused for its label. The value received is never echoed.
 *
 * The client secret is code-shaped (`zebrasecretjk`) — an IdP echoing it in `error` gets no code (`OAuthErrorCode`).
 */
final class IntrospectionContentTypeTest extends TestCase
{
    private const SUFFIX = 'introspection response Content-Type is not application/json';
    private const SECRET = 'zebrasecretjk';
    private const ERR = '{"error":"invalid_client","error_description":"x"}';
    private const ACTIVE = '{"active":true,"sub":"u1"}';
    private const ECHO = '{"error":"zebrasecretjk"}';

    protected function setUp(): void
    {
        ini_set('zend.exception_ignore_args', '0');   // trace args are rendered too (production php.ini collects none)
    }

    /**
     * want: `ok`, the code carried, null (no code, the suffix) or `withheld` (no code, the secret shown nowhere).
     *
     * @return array<string, array{int, ?string, string, ?string}> status, Content-Type (null: none), body, want
     */
    private static function cells(): array
    {
        return [
            'a1 400 application/json ERR' => [400, 'application/json', self::ERR, 'invalid_client'],
            'a2 400 text/plain ERR' => [400, 'text/plain', self::ERR, 'invalid_client'],
            'a3 400 no header ERR' => [400, null, self::ERR, 'invalid_client'],
            'a4 401 text/plain ERR' => [401, 'text/plain', self::ERR, 'invalid_client'],
            'b2 201 text/plain ERR' => [201, 'text/plain', self::ERR, 'invalid_client'],
            'c1 503 text/plain ERR' => [503, 'text/plain', self::ERR, 'invalid_client'],
            'd1 200 text/plain ERR' => [200, 'text/plain', self::ERR, 'invalid_client'],
            'd0 200 application/json ACTIVE' => [200, 'application/json', self::ACTIVE, 'ok'],
            'd3 200 application/json; charset=utf-8 ACTIVE' => [200, 'application/json; charset=utf-8', self::ACTIVE, 'ok'],
            'd8 200 APPLICATION/JSON ACTIVE' => [200, 'APPLICATION/JSON', self::ACTIVE, 'ok'],
            'd2 200 text/plain ACTIVE' => [200, 'text/plain', self::ACTIVE, null],
            'd7 200 text/html ACTIVE' => [200, 'text/html', self::ACTIVE, null],
            'd4 200 no header ACTIVE' => [200, null, self::ACTIVE, null],
            'd9 200 application/jsonx ACTIVE' => [200, 'application/jsonx', self::ACTIVE, null],
            'd10 200 text/plain;charset=application/json ACTIVE' => [200, 'text/plain;charset=application/json', self::ACTIVE, null],
            'd5 200 text/plain error=invalid_client' => [200, 'text/plain', 'error=invalid_client', null],
            'd6 200 form active=true&sub=u1' => [200, 'application/x-www-form-urlencoded', 'active=true&sub=u1', null],
            'e4 400 text/plain echoed secret' => [400, 'text/plain', self::ECHO, 'withheld'],
            'e2 200 text/plain echoed secret' => [200, 'text/plain', self::ECHO, 'withheld'],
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
    public function testIntrospectionContentTypeCell(string $cell): void
    {
        [$status, $type, $body, $want] = self::cells()[$cell];
        $headers = $type === null ? [] : ['Content-Type' => $type];
        $guzzle = new Client(['handler' => HandlerStack::create(new MockHandler([new Response($status, $headers, $body)]))]);
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', clientSecret: self::SECRET);
        $endpoints = new OidcEndpoints($cfg);
        $validator = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $guzzle, new HttpFactory()));
        $auth = new AuthClient($cfg, $endpoints, $validator, $guzzle);

        $result = null;
        $error = null;
        try {
            $result = $auth->introspect('tok');
        } catch (\Throwable $e) {
            $error = $e;
        }

        if ($want === 'ok') {
            self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
            self::assertNotNull($result);
            self::assertTrue($result->active);

            return;
        }
        self::assertInstanceOf(KeycloakAuthError::class, $error, $error === null ? 'no exception' : $error::class . ': ' . $error->getMessage());
        if ($want === 'withheld') {
            self::assertNull($error->oauthError, $error->getMessage());
            self::assertNotRendered($error, self::SECRET);

            return;
        }
        self::assertSame($want, $error->oauthError, $error->getMessage());
        if ($want === null) {
            self::assertStringEndsWith(self::SUFFIX, $error->getMessage());
            self::assertStringNotContainsString('text/', $error->getMessage());
            self::assertStringNotContainsString('jsonx', $error->getMessage());
        }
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
