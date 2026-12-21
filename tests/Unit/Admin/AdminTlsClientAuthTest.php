<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\ClientAuthentication;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;

/**
 * The admin facade's own client_credentials grant in `tls_client_auth` mode: the factory does not refuse for want of a
 * secret, and the grant sends `grant_type` + `client_id` as form fields with no `client_secret` field and no `Authorization`
 * header (Keycloak 26.6 `client-x509` accepts exactly that and refuses Basic `id:`). The default mode still refuses a
 * config without a secret — pinned by `KeycloakClientTest::testAdminOfAConfigWithoutAClientSecretRefusesWithAConfigError`.
 *
 * Real stack against the `php -S` fake IdP (`FakeBearerIdp`) — fschmtt builds the form, so a fake handler cannot see it.
 */
final class AdminTlsClientAuthTest extends TestCase
{
    use FakeBearerIdp;

    protected function setUp(): void
    {
        self::forgetRequests();
        self::serve(self::jwt('a'), 200, '[]');
    }

    private function base(): string
    {
        return 'http://127.0.0.1:' . self::$port;
    }

    public function testAdminTlsClientAuthGrantSendsFormClientIdOnly(): void
    {
        $admin = KeycloakClient::create(new KeycloakConfig(
            $this->base(),
            'r',
            'svc',
            readTimeout: 10.0,
            clientAuthentication: ClientAuthentication::tlsClientAuth(),
        ))->admin();

        self::assertCount(0, $admin->users()->search());

        $grants = self::grantForms();
        self::assertCount(1, $grants);
        [$authorization, $form] = $grants[0];
        self::assertNull($authorization, 'the admin grant sent an Authorization header');
        self::assertSame('client_credentials', $form['grant_type'] ?? null);
        self::assertSame('svc', $form['client_id'] ?? null);
        self::assertArrayNotHasKey('client_secret', $form, 'the admin grant sent a client_secret field');
        // the admin call itself went out with the granted bearer
        self::assertSame('Bearer ' . self::jwt('a'), self::adminRequests()[0][2] ?? null);
    }

    /** The control: with a secret the admin grant keeps today's body placement. */
    public function testAdminTlsClientAuthControlWithASecretKeepsTheBodyPlacement(): void
    {
        $admin = KeycloakClient::create(new KeycloakConfig($this->base(), 'r', 'svc', 'adm-s3cr3t', readTimeout: 10.0))->admin();

        $admin->users()->search();

        [$authorization, $form] = self::grantForms()[0];
        self::assertNull($authorization);
        self::assertSame('svc', $form['client_id'] ?? null);
        self::assertSame('adm-s3cr3t', $form['client_secret'] ?? null);
    }
}
