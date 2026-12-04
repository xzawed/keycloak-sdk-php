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
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * A 200 token response is used only when it is labelled `application/json` (RFC 6749 §5.1).
 *
 * Measured on main 9b1b097d: a 200 token response labelled `text/plain` was taken as a token by the three league grants and
 * the provider. The rule, the same cells in every lane that posts to the token endpoint:
 *
 * - C-T1 — an error status (201, 4xx, 5xx) whose body is a JSON object carries its `error` under the OAuth-code rule whatever
 *   the `Content-Type`, no header included.
 * - C-T2 — a 200 whose body is a JSON object with an `error` that is not null or `""` fails like the 400 carrying it, whatever
 *   the `Content-Type`; it is judged before C-T3, so the code is carried.
 * - C-T3 — any other 200 succeeds only when its media type (the text before the first `;`, trimmed, ASCII case ignored) is
 *   exactly `application/json`; otherwise `KeycloakAuthError` with no code, its message ending in
 *   `token response Content-Type is not application/json` — the received value is never echoed.
 *
 * Introspection and the admin self-grant (fschmtt's own) follow the same rule in `IntrospectionContentTypeTest` and
 * `Admin\AdminGrantContentTypeTest`.
 */
final class TokenContentTypeTest extends TestCase
{
    private const SUFFIX = 'token response Content-Type is not application/json';
    private const ERR = '{"error":"invalid_grant","error_description":"x"}';
    private const TOK = '{"access_token":"t","token_type":"Bearer","expires_in":60}';

    /** @return array<string, array{int, ?string, string, ?string}> status, Content-Type (null: none), body, want */
    private static function cells(): array
    {
        return [
            'a1 400 application/json ERR' => [400, 'application/json', self::ERR, 'invalid_grant'],
            'a2 400 text/plain ERR' => [400, 'text/plain', self::ERR, 'invalid_grant'],
            'a3 400 no header ERR' => [400, null, self::ERR, 'invalid_grant'],
            'b2 201 text/plain ERR' => [201, 'text/plain', self::ERR, 'invalid_grant'],
            'c1 503 text/plain ERR' => [503, 'text/plain', self::ERR, 'invalid_grant'],
            'd1 200 text/plain ERR' => [200, 'text/plain', self::ERR, 'invalid_grant'],
            'd2 200 text/plain TOK' => [200, 'text/plain', self::TOK, null],
            'd3 200 application/json; charset=utf-8 TOK' => [200, 'application/json; charset=utf-8', self::TOK, 'ok'],
            'd4 200 no header TOK' => [200, null, self::TOK, null],
            'd0 200 application/json TOK' => [200, 'application/json', self::TOK, 'ok'],
        ];
    }

    /** @return array<string, array{string, string}> path, cell */
    public static function rows(): array
    {
        $rows = [];
        foreach (['P1 clientCredentialsToken', 'P2 ClientCredentialsTokenProvider', 'P3 refresh', 'P4 exchangeCode'] as $path) {
            foreach (array_keys(self::cells()) as $cell) {
                $rows["$path · $cell"] = [$path, $cell];
            }
        }

        return $rows;
    }

    #[DataProvider('rows')]
    public function testTokenContentTypeCell(string $path, string $cell): void
    {
        [$status, $type, $body, $want] = self::cells()[$cell];
        $headers = $type === null ? [] : ['Content-Type' => $type];
        $guzzle = new Client(['handler' => HandlerStack::create(new MockHandler([new Response($status, $headers, $body)]))]);
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c', clientSecret: 's3cr3t-value');
        $endpoints = new OidcEndpoints($cfg);

        $result = null;
        $error = null;
        try {
            if ($path === 'P2 ClientCredentialsTokenProvider') {
                $factory = new HttpFactory();
                $result = (new ClientCredentialsTokenProvider($cfg, $endpoints, $guzzle, $factory, $factory))->getToken();
            } else {
                $validator = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $guzzle, new HttpFactory()));
                $auth = new AuthClient($cfg, $endpoints, $validator, $guzzle);
                $result = match ($path) {
                    'P1 clientCredentialsToken' => $auth->clientCredentialsToken()->accessToken,
                    'P3 refresh' => $auth->refresh('rt-sent')->accessToken,
                    default => $auth->exchangeCode('code-sent', str_repeat('v', 43))->accessToken,
                };
            }
        } catch (\Throwable $e) {
            $error = $e;
        }

        if ($want === 'ok') {
            self::assertNull($error, $error === null ? '' : $error::class . ': ' . $error->getMessage());
            self::assertSame('t', $result);

            return;
        }
        self::assertInstanceOf(KeycloakAuthError::class, $error, $error === null ? 'no exception' : $error::class . ': ' . $error->getMessage());
        self::assertSame($want, $error->oauthError, $error->getMessage());
        if ($want === null) {
            self::assertStringEndsWith(self::SUFFIX, $error->getMessage());
            self::assertStringNotContainsString('text/plain', $error->getMessage());
        }
    }
}
