<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\ClientAuthentication;
use Xzawed\Keycloak\Exception\KeycloakAdminError;
use Xzawed\Keycloak\Internal\ClientAssertion;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\Tests\Unit\PrivateKeyJwtFixtures;

/**
 * The admin facade's own grant in `private_key_jwt` mode, on the real stack against the `php -S` fake IdP (`FakeBearerIdp`)
 * — fschmtt builds the form, so a fake handler cannot see it. The factory does not refuse for want of a secret (T7); each
 * grant carries `client_assertion_type` and a new `client_assertion` exactly once, `client_id` = the configured id, no
 * `client_secret` field and no `Authorization` header (T1); the assertion verifies and its aud is the issuer (T2); a second
 * grant carries a different jti (T3).
 */
final class AdminPrivateKeyJwtTest extends TestCase
{
    use FakeBearerIdp;
    use PrivateKeyJwtFixtures;

    protected function setUp(): void
    {
        self::forgetRequests();
        self::serve(self::jwt('a'), 200, '[]');
    }

    /** @return list<array{?string, string}> the token grants, in order: [Authorization value or null, raw form body] */
    private static function rawGrants(): array
    {
        $out = [];
        $log = @file(self::$dir . '/requests.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($log === false ? [] : $log as $line) {
            $r = json_decode($line, true);
            if (\is_array($r) && \is_string($r[1] ?? null) && str_ends_with($r[1], '/protocol/openid-connect/token')) {
                $auth = \is_string($r[2] ?? null) ? hex2bin($r[2]) : false;
                $out[] = [$auth === false ? null : $auth, \is_string($r[4] ?? null) ? (string) hex2bin($r[4]) : ''];
            }
        }

        return $out;
    }

    private static function occurrences(string $body, string $field): int
    {
        return \count(array_filter(explode('&', $body), static fn (string $pair): bool => urldecode(explode('=', $pair, 2)[0]) === $field));
    }

    /** @return array{0: array<string, mixed>, 1: array<string, mixed>, 2: string} header, claims, the assertion */
    private static function checkedGrant(?string $authorization, string $body, ?string $frontend = null): array
    {
        parse_str($body, $form);
        self::assertNull($authorization, 'the admin grant sent an Authorization header');
        self::assertSame('client_credentials', $form['grant_type'] ?? null);
        self::assertContains($form['client_id'] ?? null, [null, 'svc']);
        self::assertArrayNotHasKey('client_secret', $form, 'the admin grant sent a client_secret field');
        self::assertSame(1, self::occurrences($body, 'client_assertion_type'), $body);
        self::assertSame(1, self::occurrences($body, 'client_assertion'), $body);
        self::assertSame(ClientAssertion::TYPE, $form['client_assertion_type'] ?? null);
        $jwt = $form['client_assertion'] ?? null;
        self::assertIsString($jwt);
        self::assertTrue(self::verifies($jwt, self::publicKeyOf(self::pem('ec-p256')), 'ES256'));
        [$header, $claims] = self::decodeAssertion($jwt);
        self::assertSame('ES256', $header['alg'] ?? null);
        self::assertSame('adm-kid', $header['kid'] ?? null);
        self::assertSame('svc', $claims['iss'] ?? null);
        self::assertSame('svc', $claims['sub'] ?? null);
        self::assertSame(($frontend ?? 'http://127.0.0.1:' . self::$port) . '/realms/r', $claims['aud'] ?? null);

        return [$header, $claims, $jwt];
    }

    private static function pkjwtConfig(?string $frontendUrl = null): KeycloakConfig
    {
        return new KeycloakConfig(
            'http://127.0.0.1:' . self::$port,
            'r',
            'svc',
            readTimeout: 10.0,
            frontendUrl: $frontendUrl,
            clientAuthentication: ClientAuthentication::privateKeyJwt(self::pem('ec-p256'), 'ES256', 'adm-kid'),
        );
    }

    public function testAdminPrivateKeyJwtGrantSendsTheAssertionOnce(): void
    {
        $admin = KeycloakClient::create(self::pkjwtConfig())->admin();   // T7 — no secret, no refusal

        self::assertCount(0, $admin->users()->search());

        $grants = self::rawGrants();
        self::assertCount(1, $grants);
        self::checkedGrant(...$grants[0]);
        self::assertSame('Bearer ' . self::jwt('a'), self::adminRequests()[0][2] ?? null);
    }

    public function testAdminPrivateKeyJwtAudienceIsTheFrontendIssuer(): void
    {
        KeycloakClient::create(self::pkjwtConfig('https://login.example'))->admin()->users()->search();

        [$authorization, $body] = self::rawGrants()[0];
        self::checkedGrant($authorization, $body, 'https://login.example');
    }

    /** A second grant (after a 401 dropped the cached token) carries a new assertion. */
    public function testAdminPrivateKeyJwtEachGrantSignsANewAssertion(): void
    {
        self::serve(self::jwt('a'), 401, '{"error":"HTTP 401 Unauthorized"}');
        $admin = KeycloakClient::create(self::pkjwtConfig())->admin();
        try {
            $admin->users()->search();
            self::fail('a 401 was not an error');
        } catch (KeycloakAdminError) {
            // the cached token is dropped — the next call grants anew
        }
        self::serve(self::jwt('b'), 200, '[]');
        $admin->users()->search();

        $grants = self::rawGrants();
        self::assertCount(2, $grants);
        $first = self::checkedGrant(...$grants[0])[1]['jti'] ?? null;
        $second = self::checkedGrant(...$grants[1])[1]['jti'] ?? null;
        self::assertIsString($first);
        self::assertNotSame($first, $second, 'the admin grants reused an assertion');
    }
}
