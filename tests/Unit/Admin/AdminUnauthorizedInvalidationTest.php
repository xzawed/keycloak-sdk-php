<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Exception\KeycloakAdminError;
use Xzawed\Keycloak\Internal\AdminResponseBody;
use Xzawed\Keycloak\Internal\AdminTokenStorage;

/**
 * An admin facade request answered HTTP 401 drops the cached admin token — the next facade call grants anew (X-01).
 *
 * fschmtt holds the admin token in its token storage and re-grants only when the token's `exp` is near
 * (`Client::isAuthorized`); measured on main d6ccf64c: token A cached, a facade GET answered 401, the next facade call sent A
 * again with one grant in all. The SDK now hands fschmtt its own storage (`AdminTokenStorage`), and the admin stack's
 * middleware calls its compare-and-invalidate with the bearer the 401 request sent: the cache is dropped only while it still
 * holds that token (a token granted since is kept). The 401 call fails as before — no retry, nothing resent. Not for the
 * token grant (its failure is the auth error) and not for `raw()` requests.
 */
final class AdminUnauthorizedInvalidationTest extends TestCase
{
    use FakeBearerIdp;

    private const UNAUTHORIZED = '{"error":"HTTP 401 Unauthorized"}';

    protected function setUp(): void
    {
        self::forgetRequests();
    }

    public function testAdmin401InvalidatesTheCachedTokenSoTheNextCallGrantsAnew(): void
    {
        $a = self::jwt('a');
        $b = self::jwt('b');
        self::serve($a, 401, self::UNAUTHORIZED);
        $admin = self::admin();

        try {
            $admin->users()->search();
            self::fail('a 401 was not an error');
        } catch (KeycloakAdminError $e) {
            // (c) the 401 call's error is the one main throws (measured: KeycloakAdminError · this message · 401)
            self::assertSame(KeycloakAdminError::class, $e::class);
            self::assertSame('admin request failed: HTTP 401', $e->getMessage());
            self::assertSame(401, $e->getStatusCode());
        }
        // (d) nothing is resent — one GET of the collection, with A
        self::assertSame(1, self::grants());
        $reads = self::reads();
        self::assertCount(1, $reads, 'the 401 request was resent');
        self::assertSame('Bearer ' . $a, $reads[0][2]);

        self::serve($b, 200, '[]');   // the IdP now mints B
        $admin->users()->search();

        // (a) the next facade call granted anew and sent the new token
        self::assertSame(2, self::grants(), 'the next facade call did not grant again');
        $reads = self::reads();
        self::assertCount(2, $reads);
        self::assertSame('Bearer ' . $b, $reads[1][2]);
    }

    public function testAdmin401InvalidatesNothingForARawRequest(): void
    {
        $a = self::jwt('a');
        self::serve($a, 200, '[]');
        $admin = self::admin();
        $admin->users()->search();   // A cached
        self::serve(self::jwt('b'), 401, self::UNAUTHORIZED);

        try {
            $admin->raw()->users()->search('r');
            self::fail('a raw 401 was not an error');
        } catch (\Throwable) {
            // raw() is fschmtt itself — its Guzzle exception, not ours
        }
        self::serve(self::jwt('b'), 200, '[]');
        $admin->users()->search();

        self::assertSame(1, self::grants(), 'a raw() 401 dropped the facade token');
        foreach (self::reads() as $read) {
            self::assertSame('Bearer ' . $a, $read[2]);
        }
    }

    public function testAdmin401InvalidatesOnlyTheTokenItSent(): void
    {
        $storage = new AdminTokenStorage();
        $storage->storeAccessToken(self::token(self::jwt('b')));   // B was granted since A was sent
        $client = self::stackClient($storage);

        $status = AdminResponseBody::facadeCall(static fn (): int => $client->request('GET', 'http://kc.test/admin/realms/r/users', [
            'headers' => ['Authorization' => 'Bearer ' . self::jwt('a')],
        ])->getStatusCode());

        self::assertSame(401, $status);
        self::assertSame(self::jwt('b'), $storage->retrieveAccessToken()?->toString(), 'a 401 for A dropped B');
    }

    public function testAdmin401InvalidatesTheMatchingTokenAndItsRefreshToken(): void
    {
        $storage = new AdminTokenStorage();
        $storage->storeAccessToken(self::token(self::jwt('a')));
        $storage->storeRefreshToken(self::token(self::jwt('r')));
        $client = self::stackClient($storage);

        AdminResponseBody::facadeCall(static fn (): int => $client->request('GET', 'http://kc.test/admin/realms/r/users', [
            'headers' => ['Authorization' => 'Bearer ' . self::jwt('a')],
        ])->getStatusCode());

        self::assertNull($storage->retrieveAccessToken());
        self::assertNull($storage->retrieveRefreshToken(), 'a refresh grant would carry on the session the 401 refused');
    }

    public function testAdmin401InvalidatesNothingOutsideAFacadeCallOrOnOtherStatuses(): void
    {
        $storage = new AdminTokenStorage();
        $storage->storeAccessToken(self::token(self::jwt('a')));
        $client = self::stackClient($storage, 403);
        $send = static fn (): int => $client->request('GET', 'http://kc.test/admin/realms/r/users', [
            'headers' => ['Authorization' => 'Bearer ' . self::jwt('a')],
        ])->getStatusCode();

        self::assertSame(403, AdminResponseBody::facadeCall($send));   // 403 — the token is good, the grant is not
        $client401 = self::stackClient($storage);
        self::assertSame(401, $client401->request('GET', 'http://kc.test/admin/realms/r/users', [
            'headers' => ['Authorization' => 'Bearer ' . self::jwt('a')],
        ])->getStatusCode());   // not a facade call (`raw()`)

        self::assertSame(self::jwt('a'), $storage->retrieveAccessToken()?->toString());
    }

    public function testTheTokenStorageDumpPrintsNoToken(): void
    {
        $storage = new AdminTokenStorage();
        self::assertSame(['accessToken' => null, 'refreshToken' => null], $storage->__debugInfo());
        $storage->storeAccessToken(self::token(self::jwt('a')));
        $storage->storeRefreshToken(self::token(self::jwt('r')));

        $dump = print_r($storage, true);

        self::assertStringNotContainsString(self::jwt('a'), $dump);
        self::assertStringNotContainsString(self::jwt('r'), $dump);
        self::assertStringContainsString('***', $dump);
    }

    /** @return list<array{string, string, ?string, string}> the facade's reads of the users collection */
    private static function reads(): array
    {
        return array_values(array_filter(self::adminRequests(), static fn (array $r): bool => $r[1] === '/admin/realms/r/users'));
    }

    /** @param non-empty-string $jwt */
    private static function token(string $jwt): \Lcobucci\JWT\Token
    {
        return (new Parser(new JoseEncoder()))->parse($jwt);
    }

    /** The admin stack's middleware over a fake transport answering `$status` (empty JSON list). */
    private static function stackClient(AdminTokenStorage $storage, int $status = 401): GuzzleClient
    {
        $stack = HandlerStack::create(new MockHandler([new Response($status, ['Content-Type' => 'application/json'], '[]')]));
        $stack->push($storage->middleware(static fn (): bool => false), 'admin_token_invalidation');

        return new GuzzleClient(['handler' => $stack, 'http_errors' => false]);
    }
}
