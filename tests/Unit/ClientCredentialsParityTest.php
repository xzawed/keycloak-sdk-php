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
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\AuthClient;
use Xzawed\Keycloak\ClientCredentialsTokenProvider;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * Registry `client-credentials-implemented-twice` — the client_credentials grant exists twice: `AuthClient::
 * clientCredentialsToken()` (league) and the public `ClientCredentialsTokenProvider`. For one config they send the same
 * token request. Measured before the fix: with no scopes configured, `AuthClient` omits the `scope` parameter and the
 * provider sent `scope=` (empty). Client authentication (client_id · client_secret in the body, no `client_secret` key for
 * no secret — `TlsClientAuthTest` — and no `Authorization`) is compared here too. ⚠️ `redirect_uri` is left out of the comparison — league adds
 * it to every grant and the provider never sent it; that is not this item.
 */
final class ClientCredentialsParityTest extends TestCase
{
    /**
     * The token request one lane sent: [Authorization header, body parameters without `redirect_uri`, sorted by name].
     *
     * @return array{0: string, 1: array<int|string, mixed>}
     */
    private static function sent(KeycloakConfig $cfg, bool $provider): array
    {
        $requests = [];
        $respond = static function (RequestInterface $request) use (&$requests): Response {
            $requests[] = $request;

            return new Response(
                200,
                ['Content-Type' => 'application/json'],
                json_encode(['access_token' => 'AT', 'token_type' => 'Bearer', 'expires_in' => 300], JSON_THROW_ON_ERROR),
            );
        };
        $guzzle = new Client(['handler' => HandlerStack::create(new MockHandler([$respond]))]);
        $endpoints = new OidcEndpoints($cfg);
        if ($provider) {
            $factory = new HttpFactory();
            self::assertSame('AT', (new ClientCredentialsTokenProvider($cfg, $endpoints, $guzzle, $factory, $factory))->getToken());
        } else {
            $validator = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $guzzle, new HttpFactory()));
            self::assertSame('AT', (new AuthClient($cfg, $endpoints, $validator, $guzzle))->clientCredentialsToken()->accessToken);
        }
        self::assertCount(1, $requests);
        $request = $requests[0];
        parse_str((string) $request->getBody(), $body);
        unset($body['redirect_uri']);
        ksort($body);

        return [$request->getHeaderLine('Authorization'), $body];
    }

    /**
     * @return iterable<string, array{0: array<int, string>, 1: ?string}>
     */
    public static function configs(): iterable
    {
        yield 'no scopes' => [[], 's3cr3t'];
        yield 'no scopes, no secret' => [[], null];
        yield 'default scopes' => [['openid'], 's3cr3t'];
        yield 'two scopes' => [['openid', 'profile'], 's3cr3t'];
        yield 'one empty scope' => [[''], 's3cr3t'];
    }

    /**
     * @param array<int, string> $scopes
     */
    #[DataProvider('configs')]
    public function testProviderMatchesAuthTokenRequest(array $scopes, ?string $secret): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: $secret, scopes: $scopes);

        self::assertSame(self::sent($cfg, provider: false), self::sent($cfg, provider: true));
    }

    public function testProviderMatchesAuthScopeOmittedWhenNoScopes(): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: 's3cr3t', scopes: []);

        [, $auth] = self::sent($cfg, provider: false);
        [, $provider] = self::sent($cfg, provider: true);
        self::assertArrayNotHasKey('scope', $auth);
        self::assertArrayNotHasKey('scope', $provider);
    }
}
