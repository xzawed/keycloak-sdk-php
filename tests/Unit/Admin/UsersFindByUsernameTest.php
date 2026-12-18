<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Exception\KeycloakAdminError;
use Xzawed\Keycloak\Exception\KeycloakConflictError;

/**
 * `users()->findByUsername()` — one user by **exact** username, the port of Rust `AdminClient::find_user_by_username`. It
 * asks `exact=true&first=0&max=2&username=<u>`: Keycloak keeps usernames unique in a realm, so an exact answer holds 0 or 1;
 * `max=2` (not 1) tells a broken uniqueness from a truncated page, and two answers are a conflict — never the first.
 * Driven over the real stack against the fake Keycloak (`FakeBearerIdp`).
 */
final class UsersFindByUsernameTest extends TestCase
{
    use FakeBearerIdp;

    protected function setUp(): void
    {
        self::forgetRequests();
    }

    public function testFindByUsernameSendsTheExactQuery(): void
    {
        self::serve(self::jwt('a'), 200, '[]');

        self::admin()->users()->findByUsername('al ice+%');

        $reads = array_values(array_filter(self::adminRequests(), static fn (array $r): bool => $r[1] === '/admin/realms/r/users'));
        self::assertCount(1, $reads, 'one GET of the users collection');
        self::assertSame('GET', $reads[0][0]);
        self::assertSame('exact=true&first=0&max=2&username=al+ice%2B%25', $reads[0][3]);
    }

    public function testFindByUsernameAbsentIsNull(): void
    {
        self::serve(self::jwt('a'), 200, '[]');

        self::assertNull(self::admin()->users()->findByUsername('alice'));
    }

    public function testFindByUsernameOneIsThatUser(): void
    {
        self::serve(self::jwt('a'), 200, '[{"id":"u1","username":"alice"}]');

        $user = self::admin()->users()->findByUsername('alice');

        self::assertNotNull($user);
        self::assertSame('u1', $user->getId());
        self::assertSame('alice', $user->getUsername());
    }

    public function testFindByUsernameTwoIsAConflict(): void
    {
        self::serve(self::jwt('a'), 200, '[{"id":"u1","username":"alice"},{"id":"u2","username":"alice"}]');

        try {
            self::admin()->users()->findByUsername('alice');
            self::fail('two exact matches were read as one user');
        } catch (KeycloakConflictError $e) {
            self::assertSame(409, $e->getStatusCode());
            self::assertSame(409, $e->getCode());
            self::assertStringNotContainsString('alice', $e->getMessage(), 'the message quotes the username');
            self::assertStringNotContainsString('u1', $e->getMessage());
        }
    }

    public function testFindByUsernameErrorIsTranslatedAsSearch(): void
    {
        self::serve(self::jwt('a'), 404, '{"error":"realm not found"}');

        try {
            self::admin()->users()->findByUsername('alice');
            self::fail('a 404 was not an error');
        } catch (KeycloakAdminError $e) {
            self::assertSame(404, $e->getStatusCode());
            self::assertSame('admin request failed: HTTP 404', $e->getMessage());
        }
    }
}
