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
use Xzawed\Keycloak\ClientAuthentication;
use Xzawed\Keycloak\ClientCredentialsTokenProvider;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * Secretless client authentication and the opt-in `tls_client_auth` mode (RFC 8705 §2).
 *
 * Whenever no client secret is configured (null or `""` — the same "none" the admin refusal already uses), every request
 * that identifies the client sends `client_id` as a form field and NO `Authorization` header and NO `client_secret` field.
 * Measured on Keycloak 26.6 with a `client-x509` client: Basic `id:` is refused (client_credentials 400, introspection 401)
 * while a form `client_id` is accepted. Before the fix PHP sent `client_secret=` on the three league grants, the token
 * provider and logout, and Basic `svc:` on introspection.
 *
 * With a secret configured the placement is unchanged: the grants, the provider and logout put it in the body,
 * introspection in Basic.
 */
final class TlsClientAuthTest extends TestCase
{
    private const SECRET = 'tls-canary-s3cr3t';

    private const SITES = ['client_credentials', 'authorization_code', 'refresh_token', 'introspection', 'logout', 'provider'];

    private static function tls(): ClientAuthentication
    {
        return ClientAuthentication::tlsClientAuth();
    }

    /**
     * The one request a site sent: [Authorization header line, body form fields].
     *
     * @return array{0: string, 1: array<int|string, mixed>}
     */
    private static function sent(KeycloakConfig $cfg, string $site): array
    {
        $requests = [];
        $respond = static function (RequestInterface $request) use (&$requests, $site): Response {
            $requests[] = $request;
            if ($site === 'logout') {
                return new Response(204);
            }
            $body = $site === 'introspection'
                ? ['active' => false]
                : ['access_token' => 'AT', 'token_type' => 'Bearer', 'expires_in' => 300];

            return new Response(200, ['Content-Type' => 'application/json'], json_encode($body, JSON_THROW_ON_ERROR));
        };
        $guzzle = new Client(['handler' => HandlerStack::create(new MockHandler([$respond]))]);
        $endpoints = new OidcEndpoints($cfg);
        $factory = new HttpFactory();
        if ($site === 'provider') {
            self::assertSame('AT', (new ClientCredentialsTokenProvider($cfg, $endpoints, $guzzle, $factory, $factory))->getToken());
        } else {
            $auth = new AuthClient($cfg, $endpoints, new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $guzzle, $factory)), $guzzle);
            match ($site) {
                'client_credentials' => self::assertSame('AT', $auth->clientCredentialsToken()->accessToken),
                'authorization_code' => self::assertSame('AT', $auth->exchangeCode('the-code', 'the-verifier', redirectUri: 'https://app.test/cb')->accessToken),
                'refresh_token' => self::assertSame('AT', $auth->refresh('the-refresh')->accessToken),
                'introspection' => self::assertFalse($auth->introspect('the-token')->active),
                'logout' => $auth->logout('the-refresh'),
                default => self::fail("unknown site $site"),
            };
        }
        self::assertCount(1, $requests);
        parse_str((string) $requests[0]->getBody(), $form);

        return [$requests[0]->getHeaderLine('Authorization'), $form];
    }

    /** @return iterable<string, array{0: string, 1: ?string, 2: bool}> */
    public static function secretlessCells(): iterable
    {
        foreach (self::SITES as $site) {
            yield "$site, default mode, null secret" => [$site, null, false];
            yield "$site, default mode, empty secret" => [$site, '', false];
            yield "$site, tls_client_auth" => [$site, null, true];
        }
    }

    #[DataProvider('secretlessCells')]
    public function testSecretlessRequestSendsFormClientIdOnly(string $site, ?string $secret, bool $tls): void
    {
        $cfg = new KeycloakConfig(
            serverUrl: 'http://kc:8080',
            realm: 'r',
            clientId: 'svc',
            clientSecret: $secret,
            clientAuthentication: $tls ? self::tls() : null,
        );

        [$authorization, $form] = self::sent($cfg, $site);

        self::assertSame('', $authorization, "$site sent an Authorization header");
        self::assertSame('svc', $form['client_id'] ?? null, "$site sent no form client_id");
        self::assertArrayNotHasKey('client_secret', $form, "$site sent a client_secret field");
    }

    /** @return iterable<string, array{0: string}> */
    public static function sites(): iterable
    {
        foreach (self::SITES as $site) {
            yield $site => [$site];
        }
    }

    /** The control: with a secret the placement is today's — Basic for introspection, the body everywhere else. */
    #[DataProvider('sites')]
    public function testTlsClientAuthControlWithASecretKeepsTodaysPlacement(string $site): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: self::SECRET);

        [$authorization, $form] = self::sent($cfg, $site);

        if ($site === 'introspection') {
            self::assertSame('Basic ' . base64_encode('svc:' . self::SECRET), $authorization);
            self::assertArrayNotHasKey('client_secret', $form);
            self::assertArrayNotHasKey('client_id', $form);
        } else {
            self::assertSame('', $authorization);
            self::assertSame('svc', $form['client_id'] ?? null);
            self::assertSame(self::SECRET, $form['client_secret'] ?? null);
        }
    }

    public function testTlsClientAuthWithASecretIsAConfigErrorThatDoesNotEchoIt(): void
    {
        try {
            new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: self::SECRET, clientAuthentication: self::tls());
            self::fail('a secret with tls_client_auth was accepted');
        } catch (KeycloakConfigError $e) {
            self::assertSame('clientSecret must not be set when client authentication is tls_client_auth', $e->getMessage());
            self::assertStringNotContainsString(self::SECRET, $e->getMessage());
            self::assertStringNotContainsString(self::SECRET, (string) $e);
        }
    }

    /** `""` is no secret (as for the admin refusal and the request shape), so it is not the B3 conflict. */
    public function testTlsClientAuthWithAnEmptySecretIsNoSecret(): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: '', clientAuthentication: self::tls());

        self::assertSame('tls_client_auth', $cfg->clientAuthentication()?->method());
    }

    public function testTlsClientAuthGetterAndDefault(): void
    {
        $default = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc');
        self::assertNull($default->clientAuthentication());

        // No TLS client certificate configured is allowed — a mesh or a proxy may present it.
        $tls = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientAuthentication: self::tls());
        self::assertSame('tls_client_auth', $tls->clientAuthentication()?->method());
        self::assertNull($tls->tlsClientCert());
        self::assertEquals(ClientAuthentication::tlsClientAuth(), $tls->clientAuthentication());
    }

    public function testTlsClientAuthIsAGetterNotAPublicProperty(): void
    {
        $public = array_map(
            static fn (\ReflectionProperty $p): string => $p->getName(),
            (new \ReflectionClass(KeycloakConfig::class))->getProperties(\ReflectionProperty::IS_PUBLIC),
        );
        self::assertNotContains('clientAuthentication', $public);
        self::assertSame([], (new \ReflectionClass(ClientAuthentication::class))->getProperties(\ReflectionProperty::IS_PUBLIC));
        $constructor = (new \ReflectionClass(ClientAuthentication::class))->getConstructor();
        self::assertNotNull($constructor);
        self::assertTrue($constructor->isPrivate(), 'a public constructor would let any method string in');
        $params = (new \ReflectionClass(KeycloakConfig::class))->getConstructor()?->getParameters() ?? [];
        $last = $params[\count($params) - 1];
        self::assertSame('clientAuthentication', $last->getName(), 'the new parameter must be appended last');
        self::assertTrue($last->allowsNull());
        self::assertTrue($last->isDefaultValueAvailable() && $last->getDefaultValue() === null);
    }

    public function testTlsClientAuthInTheSerializedConfig(): void
    {
        $tls = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientAuthentication: self::tls());
        $default = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: self::SECRET);

        self::assertSame('tls_client_auth', $tls->jsonSerialize()['clientAuthentication'] ?? null);
        self::assertArrayHasKey('clientAuthentication', $default->jsonSerialize());
        self::assertNull($default->jsonSerialize()['clientAuthentication']);
        self::assertStringContainsString('tls_client_auth', print_r($tls, true));
        self::assertStringContainsString('"clientAuthentication":"tls_client_auth"', json_encode($tls, JSON_THROW_ON_ERROR));
        self::assertStringContainsString('clientAuthentication=tls_client_auth', (string) $tls);
        self::assertStringNotContainsString(self::SECRET, print_r($default, true) . json_encode($default, JSON_THROW_ON_ERROR) . $default);
    }

    /** No refusal fires for want of a secret in tls_client_auth mode — the grant, provider and introspection all go out. */
    public function testTlsClientAuthNeedsNoSecretOnAnyLane(): void
    {
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientAuthentication: self::tls());
        foreach (['client_credentials', 'provider', 'introspection'] as $site) {
            [, $form] = self::sent($cfg, $site);
            self::assertSame('svc', $form['client_id'] ?? null, $site);
        }
    }
}
