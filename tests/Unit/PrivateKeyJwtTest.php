<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\AuthClient;
use Xzawed\Keycloak\ClientAuthentication;
use Xzawed\Keycloak\ClientCredentialsTokenProvider;
use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\Exception\KeycloakConfigError;
use Xzawed\Keycloak\Internal\ClientAssertion;
use Xzawed\Keycloak\Internal\ClientAssertionKey;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * `private_key_jwt` client authentication (OIDC Core §9 · RFC 7523 §2.2): every request that identifies the client sends
 * `client_assertion_type` + a new `client_assertion` as form fields, no `client_secret` field and no `Authorization` header;
 * `client_id` is absent or the configured id. The assertion's claims are exactly iss · sub · aud · jti · iat · exp, its `aud`
 * the realm issuer the SDK validates against (the frontendUrl one when set). Measured on Keycloak 26.6 ("Signed JWT").
 */
final class PrivateKeyJwtTest extends TestCase
{
    use PrivateKeyJwtFixtures;

    private const SITES = ['client_credentials', 'authorization_code', 'refresh_token', 'introspection', 'logout', 'provider'];

    private const ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384'];

    private const ISSUER = 'http://kc:8080/realms/r';

    private static function pkjwt(string $alg = 'RS256', ?string $kid = null): ClientAuthentication
    {
        return ClientAuthentication::privateKeyJwt(self::pem(self::keyFor($alg)), $alg, $kid);
    }

    private static function config(ClientAuthentication $auth, ?string $frontendUrl = null): KeycloakConfig
    {
        return new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', frontendUrl: $frontendUrl, clientAuthentication: $auth);
    }

    /**
     * Runs a site `$times` times on one client; the requests it sent: [Authorization header line, raw body].
     *
     * @return list<array{0: string, 1: string}>
     */
    private static function sent(KeycloakConfig $cfg, string $site, int $times = 1): array
    {
        $requests = [];
        $respond = static function (RequestInterface $request) use (&$requests, $site): Response {
            $requests[] = $request;
            if ($site === 'logout') {
                return new Response(204);
            }
            $body = $site === 'introspection'
                ? ['active' => false]
                // no expires_in — the provider never caches it, so each getToken() grants anew
                : ['access_token' => 'AT', 'token_type' => 'Bearer'];

            return new Response(200, ['Content-Type' => 'application/json'], json_encode($body, JSON_THROW_ON_ERROR));
        };
        $guzzle = new Client(['handler' => HandlerStack::create(new MockHandler(array_fill(0, $times, $respond)))]);
        $endpoints = new OidcEndpoints($cfg);
        $factory = new HttpFactory();
        $provider = new ClientCredentialsTokenProvider($cfg, $endpoints, $guzzle, $factory, $factory);
        $auth = new AuthClient($cfg, $endpoints, new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $guzzle, $factory)), $guzzle);
        for ($i = 0; $i < $times; $i++) {
            match ($site) {
                'provider' => self::assertSame('AT', $provider->getToken()),
                'client_credentials' => self::assertSame('AT', $auth->clientCredentialsToken()->accessToken),
                'authorization_code' => self::assertSame('AT', $auth->exchangeCode('the-code', 'the-verifier', redirectUri: 'https://app.test/cb')->accessToken),
                'refresh_token' => self::assertSame('AT', $auth->refresh('the-refresh')->accessToken),
                'introspection' => self::assertFalse($auth->introspect('the-token')->active),
                'logout' => $auth->logout('the-refresh'),
                default => self::fail("unknown site $site"),
            };
        }
        self::assertCount($times, $requests);

        return array_map(static fn (RequestInterface $r): array => [$r->getHeaderLine('Authorization'), (string) $r->getBody()], $requests);
    }

    /** How many times the raw form body names `$field`. */
    private static function occurrences(string $body, string $field): int
    {
        return \count(array_filter(explode('&', $body), static fn (string $pair): bool => urldecode(explode('=', $pair, 2)[0]) === $field));
    }

    /** @return iterable<string, array{0: string}> */
    public static function sites(): iterable
    {
        foreach (self::SITES as $site) {
            yield $site => [$site];
        }
    }

    /** T1 — the request shape on every covered request. */
    #[DataProvider('sites')]
    public function testPrivateKeyJwtRequestShape(string $site): void
    {
        [[$authorization, $body]] = self::sent(self::config(self::pkjwt()), $site);
        parse_str($body, $form);

        self::assertSame('', $authorization, "$site sent an Authorization header");
        self::assertArrayNotHasKey('client_secret', $form, "$site sent a client_secret field");
        self::assertContains($form['client_id'] ?? null, [null, 'svc'], "$site sent a client_id other than the configured one");
        self::assertSame(1, self::occurrences($body, 'client_assertion_type'));
        self::assertSame(1, self::occurrences($body, 'client_assertion'));
        self::assertSame(ClientAssertion::TYPE, $form['client_assertion_type'] ?? null);
        self::assertIsString($form['client_assertion'] ?? null);
        self::assertTrue(self::verifies($form['client_assertion'], self::publicKeyOf(self::pem('rsa2048')), 'RS256'), "$site: the assertion does not verify");
    }

    /** @return iterable<string, array{0: string, 1: ?string}> */
    public static function algorithms(): iterable
    {
        foreach (self::ALGS as $alg) {
            yield "$alg, no kid" => [$alg, null];
            yield "$alg, kid" => [$alg, 'kid-1'];
        }
    }

    /** T2 · T6 — every algorithm's assertion verifies with the matching public key and carries exactly the pinned claims. */
    #[DataProvider('algorithms')]
    public function testPrivateKeyJwtAssertionVerifiesAndCarriesThePinnedClaims(string $alg, ?string $kid): void
    {
        [[, $body]] = self::sent(self::config(self::pkjwt($alg, $kid)), 'client_credentials');
        parse_str($body, $form);
        $jwt = $form['client_assertion'] ?? null;
        self::assertIsString($jwt);
        [$header, $claims] = self::decodeAssertion($jwt);

        self::assertTrue(self::verifies($jwt, self::publicKeyOf(self::pem(self::keyFor($alg))), $alg), "$alg does not verify");
        // The verifier is not vacuous: another subject with the same signature does not verify.
        [$h, , $s] = explode('.', $jwt);
        $forged = $h . '.' . rtrim(strtr(base64_encode((string) json_encode(['sub' => 'other'] + $claims)), '+/', '-_'), '=') . '.' . $s;
        self::assertFalse(self::verifies($forged, self::publicKeyOf(self::pem(self::keyFor($alg))), $alg), "$alg verifier accepted a forgery");
        self::assertSame($alg, $header['alg'] ?? null);
        if ($kid === null) {
            self::assertArrayNotHasKey('kid', $header);
        } else {
            self::assertSame($kid, $header['kid'] ?? null);
        }
        $names = array_keys($claims);
        sort($names);
        self::assertSame(['aud', 'exp', 'iat', 'iss', 'jti', 'sub'], $names, 'the claim set is not exactly iss/sub/aud/jti/iat/exp');
        self::assertSame('svc', $claims['iss']);
        self::assertSame('svc', $claims['sub']);
        self::assertSame(self::ISSUER, $claims['aud'], 'aud is not the issuer as one string');
        self::assertIsInt($claims['iat']);
        self::assertIsInt($claims['exp']);
        self::assertSame(60, $claims['exp'] - $claims['iat']);
        self::assertLessThanOrEqual(5, abs($claims['iat'] - time()));
        self::assertIsString($claims['jti']);
        self::assertNotSame('', $claims['jti']);
    }

    /** Cross-check with a second implementation where it has the algorithm — firebase/php-jwt (RS* · ES256 · ES384). */
    public function testPrivateKeyJwtAssertionVerifiesWithFirebasePhpJwt(): void
    {
        foreach (['RS256', 'RS384', 'RS512', 'ES256', 'ES384'] as $alg) {
            [[, $body]] = self::sent(self::config(self::pkjwt($alg)), 'client_credentials');
            parse_str($body, $form);
            $jwt = $form['client_assertion'] ?? null;
            self::assertIsString($jwt);
            $details = openssl_pkey_get_details(self::publicKeyOf(self::pem(self::keyFor($alg))));
            self::assertIsArray($details);
            self::assertIsString($details['key']);
            $claims = JWT::decode($jwt, new Key($details['key'], $alg));
            self::assertSame('svc', $claims->sub, $alg);
        }
    }

    /** T2 — with a frontendUrl, aud is the public issuer the SDK validates against (Keycloak refuses an internal-URL issuer). */
    public function testPrivateKeyJwtAudienceIsTheFrontendIssuer(): void
    {
        foreach (['provider', 'introspection', 'logout', 'refresh_token'] as $site) {
            [[, $body]] = self::sent(self::config(self::pkjwt(), 'https://login.example'), $site);
            parse_str($body, $form);
            self::assertIsString($form['client_assertion'] ?? null);
            self::assertSame('https://login.example/realms/r', self::decodeAssertion($form['client_assertion'])[1]['aud'] ?? null, $site);
        }
    }

    /** T3 — two consecutive requests carry different jti (a new assertion each time, never cached). */
    #[DataProvider('sites')]
    public function testPrivateKeyJwtEachRequestSignsANewAssertion(string $site): void
    {
        $sent = self::sent(self::config(self::pkjwt()), $site, 2);
        $jtis = [];
        foreach ($sent as [, $body]) {
            parse_str($body, $form);
            self::assertIsString($form['client_assertion'] ?? null);
            $jtis[] = self::decodeAssertion($form['client_assertion'])[1]['jti'] ?? null;
        }
        self::assertNotSame($jtis[0], $jtis[1], "$site reused an assertion");
    }

    /** @return iterable<string, array{0: string, 1: string, 2: ?string, 3: string}> */
    public static function invalid(): iterable
    {
        $algs = 'private_key_jwt algorithm must be one of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384';
        $pkcs8 = 'private_key_jwt key must be an unencrypted PKCS#8 PEM private key (convert with: openssl pkcs8 -topk8 -nocrypt)';
        foreach (['rs256', 'HS256', 'none', 'EdDSA', '', 'RS256 ', 'ES512'] as $alg) {
            yield "algorithm '$alg'" => ['rsa2048', $alg, null, $algs];
        }
        yield 'order: unsupported algorithm and garbage PEM' => ['garbage', 'HS256', null, $algs];
        foreach (['rsa2048-pkcs1', 'rsa2048-encrypted', 'rsa2048-pub', 'ec-p256-pub', 'garbage', 'empty', 'two blocks', 'text before', 'text after', 'certificate', 'bad base64'] as $pem) {
            yield "PEM $pem" => [$pem, 'RS256', null, $pkcs8];
        }
        yield 'RSA key with ES256' => ['rsa2048', 'ES256', null, 'private_key_jwt key does not match algorithm ES256'];
        yield 'EC key with RS256' => ['ec-p256', 'RS256', null, 'private_key_jwt key does not match algorithm RS256'];
        yield 'EC key with PS256' => ['ec-p256', 'PS256', null, 'private_key_jwt key does not match algorithm PS256'];
        yield 'P-384 key with ES256' => ['ec-p384', 'ES256', null, 'private_key_jwt key does not match algorithm ES256'];
        yield 'P-521 key with ES256' => ['ec-p521', 'ES256', null, 'private_key_jwt key does not match algorithm ES256'];
        yield 'Ed25519 PKCS#8 key with RS256' => ['ed25519', 'RS256', null, 'private_key_jwt key does not match algorithm RS256'];
        yield 'Ed25519 PKCS#8 key with ES256' => ['ed25519', 'ES256', null, 'private_key_jwt key does not match algorithm ES256'];
        yield 'X25519 PKCS#8 key with PS256' => ['x25519', 'PS256', null, 'private_key_jwt key does not match algorithm PS256'];
        yield 'P-521 key with ES384' => ['ec-p521', 'ES384', null, 'private_key_jwt key does not match algorithm ES384'];
        yield 'RSA 1024' => ['rsa1024', 'RS256', null, 'private_key_jwt RSA key must be at least 2048 bits'];
        yield 'order: RSA 1024 with ES256' => ['rsa1024', 'ES256', null, 'private_key_jwt key does not match algorithm ES256'];
        yield 'order: RSA 1024 and empty keyId' => ['rsa1024', 'PS256', '', 'private_key_jwt RSA key must be at least 2048 bits'];
        yield 'empty keyId' => ['rsa2048', 'RS256', '', 'private_key_jwt keyId must not be empty'];
    }

    private static function input(string $name): string
    {
        return match ($name) {
            'garbage' => 'not a key at all -----BEGIN PRIVATE KEY----- zzz',
            'empty' => '',
            'two blocks' => self::pem('rsa2048') . self::pem('rsa2048'),
            'text before' => "my key:\n" . self::pem('rsa2048'),
            'text after' => self::pem('rsa2048') . "# rotated 2026-12\n",
            // PKCS#8 of another family, built from RFC 8410's fixed prefix + a random 32-byte private key — OpenSSL parses both
            'ed25519' => self::pkcs8Pem('302e020100300506032b657004220420'),
            'x25519' => self::pkcs8Pem('302e020100300506032b656e04220420'),
            'certificate' => (string) file_get_contents(__DIR__ . '/Fixtures/tls/client.pem'),
            'bad base64' => "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            default => self::pem($name),
        };
    }

    private static function pkcs8Pem(string $prefixHex): string
    {
        return "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode((string) hex2bin($prefixHex) . random_bytes(32)), 64, "\n") . "-----END PRIVATE KEY-----\n";
    }

    /** T4 — each validation rule, in the pinned order, with a message that quotes no part of the key. */
    #[DataProvider('invalid')]
    public function testPrivateKeyJwtValidation(string $pem, string $alg, ?string $kid, string $message): void
    {
        $input = self::input($pem);
        try {
            ClientAuthentication::privateKeyJwt($input, $alg, $kid);
            self::fail('accepted');
        } catch (KeycloakConfigError $e) {
            self::assertSame($message, $e->getMessage());
            $body = self::pemBodyLine($input);
            if ($body !== null) {
                self::assertStringNotContainsString($body, (string) $e, 'the error quotes the key');
            }
        }
    }

    /** All five accepted key/algorithm families — and surrounding whitespace and CRLF line ends are no reason to refuse. */
    public function testPrivateKeyJwtAcceptsEveryAlgorithmWithItsKey(): void
    {
        foreach (self::ALGS as $alg) {
            self::assertSame('private_key_jwt', self::pkjwt($alg)->method(), $alg);
        }
        // Normalise first — a Windows checkout (core.autocrlf) already gives the fixture CRLF.
        $lf = str_replace("\r\n", "\n", self::pem('rsa2048'));
        $crlf = "\r\n  " . str_replace("\n", "\r\n", $lf) . "\r\n";
        self::assertSame('private_key_jwt', ClientAuthentication::privateKeyJwt($crlf)->method());
    }

    public function testPrivateKeyJwtWithASecretIsAConfigErrorThatDoesNotEchoIt(): void
    {
        try {
            new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: 'pk-canary-s3cr3t', clientAuthentication: self::pkjwt());
            self::fail('a secret with private_key_jwt was accepted');
        } catch (KeycloakConfigError $e) {
            self::assertSame('clientSecret must not be set when client authentication is private_key_jwt', $e->getMessage());
            self::assertStringNotContainsString('pk-canary-s3cr3t', (string) $e);
        }
        // `""` is no secret — as for tls_client_auth.
        $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientSecret: '', clientAuthentication: self::pkjwt());
        self::assertSame('private_key_jwt', $cfg->clientAuthentication()?->method());
    }

    /** A distinctive line of the PEM body — or null when the input has none. */
    private static function pemBodyLine(string $pem): ?string
    {
        $lines = preg_split('/\r?\n/', $pem);
        $line = \is_array($lines) && \count($lines) > 3 ? $lines[2] : null;

        return $line !== null && \strlen($line) >= 32 ? $line : null;
    }

    /** T5 — no string form of the auth value or the config shows the key. */
    public function testPrivateKeyJwtMasking(): void
    {
        $pem = self::pem('rsa2048');
        $line = self::pemBodyLine($pem);
        self::assertNotNull($line);
        $auth = ClientAuthentication::privateKeyJwt($pem, 'PS256', 'kid-7');
        $cfg = self::config($auth);
        foreach (['auth' => $auth, 'config' => $cfg] as $what => $value) {
            ob_start();
            var_dump($value);
            $outs = ['var_dump' => (string) ob_get_clean(), 'print_r' => print_r($value, true), 'var_export' => var_export($value, true), 'json_encode' => (string) json_encode($value)];
            if ($value instanceof \Stringable) {
                $outs['(string)'] = (string) $value;
            }
            foreach ($outs as $how => $out) {
                self::assertStringNotContainsString($line, $out, "$what $how");
                self::assertStringNotContainsString('PRIVATE KEY', $out, "$what $how");
            }
        }
        self::assertStringContainsString('private_key_jwt', print_r($auth, true));
        self::assertStringContainsString('PS256', print_r($auth, true));
        self::assertStringContainsString('kid-7', print_r($auth, true));
        self::assertStringContainsString('clientAuthentication=private_key_jwt', (string) $cfg);
        self::assertSame('private_key_jwt', $cfg->jsonSerialize()['clientAuthentication'] ?? null);
        foreach ([$auth, $cfg] as $value) {
            try {
                serialize($value);
                self::fail('a private_key_jwt value was serialized');
            } catch (\Exception $e) {
                self::assertStringNotContainsString($line, (string) $e);
            }
        }
    }

    /** The surface stays getter-only: no public property, private constructor. */
    public function testPrivateKeyJwtSurface(): void
    {
        $rc = new \ReflectionClass(ClientAuthentication::class);
        self::assertSame([], $rc->getProperties(\ReflectionProperty::IS_PUBLIC));
        $m = $rc->getMethod('privateKeyJwt');
        self::assertTrue($m->isStatic());
        self::assertSame(['privateKeyPem', 'algorithm', 'keyId'], array_map(static fn (\ReflectionParameter $p): string => $p->getName(), $m->getParameters()));
        self::assertSame('RS256', $m->getParameters()[1]->getDefaultValue());
        self::assertNull($m->getParameters()[2]->getDefaultValue());
        self::assertNotEmpty($m->getParameters()[0]->getAttributes(\SensitiveParameter::class));
        self::assertSame(['method', 'privateKeyJwt', 'tlsClientAuth'], self::publicNonMagic($rc));
    }

    /**
     * @template T of object
     *
     * @param \ReflectionClass<T> $rc
     * @return list<string>
     */
    private static function publicNonMagic(\ReflectionClass $rc): array
    {
        $names = [];
        foreach ($rc->getMethods(\ReflectionMethod::IS_PUBLIC) as $m) {
            if (!str_starts_with($m->getName(), '__')) {
                $names[] = $m->getName();
            }
        }
        sort($names);

        return $names;
    }

    /** A runtime signing failure (it cannot happen after validation) is the auth error with the fixed message and no cause. */
    public function testPrivateKeyJwtSigningFailureIsAnAuthErrorWithoutKeyMaterial(): void
    {
        $key = ClientAssertionKey::parse(self::pem('rsa2048'), 'RS256', null);
        // Swap the parsed key for a public one — OpenSSL cannot sign with it.
        $public = self::publicKeyOf(self::pem('rsa2048'));
        foreach (['RS256', 'PS256', 'ES256'] as $alg) {
            $broken = (new \ReflectionClass(ClientAssertionKey::class))->newInstanceWithoutConstructor();
            foreach (['key' => $public, 'algorithm' => $alg, 'keyId' => null] as $prop => $value) {
                (new \ReflectionProperty(ClientAssertionKey::class, $prop))->setValue($broken, $value);
            }
            try {
                $broken->sign('svc', self::ISSUER);
                self::fail("$alg signed with a public key");
            } catch (KeycloakAuthError $e) {
                self::assertSame('private_key_jwt client assertion could not be signed', $e->getMessage());
                self::assertNull($e->getPrevious());
            }
        }
        // A client id that is not UTF-8 cannot be put in the claims.
        try {
            $key->sign("\xff", self::ISSUER);
            self::fail('signed a non-UTF-8 client id');
        } catch (KeycloakAuthError $e) {
            self::assertSame('private_key_jwt client assertion could not be signed', $e->getMessage());
        }
    }

    /** No other mode gets the fields, and its admin middleware is the handler itself (the grant goes out untouched). */
    public function testPrivateKeyJwtFieldsOnlyInThatMode(): void
    {
        $isGrant = static fn (RequestInterface $r): bool => true;
        $handler = static fn (RequestInterface $r, array $o): Response => new Response(200);
        foreach ([null, ClientAuthentication::tlsClientAuth()] as $auth) {
            $cfg = new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'svc', clientAuthentication: $auth);
            self::assertSame([], ClientAssertion::fields($cfg, self::ISSUER));
            self::assertSame($handler, ClientAssertion::grantMiddleware($cfg, $isGrant)($handler));
        }
    }

    /**
     * The admin middleware SETS the two fields on a grant's form — a field of the same name already there is replaced, not
     * repeated; other fields and other requests are left alone. A refresh grant is covered as the client_credentials one.
     */
    public function testPrivateKeyJwtAdminMiddlewareSetsTheFields(): void
    {
        $mw = ClientAssertion::grantMiddleware(self::config(self::pkjwt()), static fn (RequestInterface $r): bool => str_ends_with($r->getUri()->getPath(), '/token'));
        $seen = [];
        $handler = $mw(static function (RequestInterface $r, array $o) use (&$seen): Response {
            $seen[] = $r;

            return new Response(200);
        });
        $form = ['Content-Type' => 'application/x-www-form-urlencoded'];
        $handler(new Request('POST', 'http://kc:8080/realms/r/protocol/openid-connect/token', $form, 'grant_type=refresh_token&refresh_token=rt&client_id=svc&client_assertion=stale&client_assertion_type=x'), []);
        $handler(new Request('POST', 'http://kc:8080/realms/r/protocol/openid-connect/token', $form, ''), []);
        $handler(new Request('GET', 'http://kc:8080/admin/realms/r/users', ['Authorization' => 'Bearer t']), []);

        $refresh = (string) $seen[0]->getBody();
        parse_str($refresh, $fields);
        self::assertSame(['grant_type', 'refresh_token', 'client_id', 'client_assertion_type', 'client_assertion'], array_keys($fields));
        self::assertSame(1, self::occurrences($refresh, 'client_assertion'));
        self::assertSame(1, self::occurrences($refresh, 'client_assertion_type'));
        self::assertSame(ClientAssertion::TYPE, $fields['client_assertion_type']);
        self::assertNotSame('stale', $fields['client_assertion']);
        self::assertSame((string) \strlen($refresh), $seen[0]->getHeaderLine('Content-Length'));
        parse_str((string) $seen[1]->getBody(), $empty);
        self::assertSame(['client_assertion_type', 'client_assertion'], array_keys($empty));
        self::assertSame('', (string) $seen[2]->getBody());
    }
}
