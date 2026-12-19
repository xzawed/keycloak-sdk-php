<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use Fschmtt\Keycloak\OAuth\TokenStorageInterface;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use Lcobucci\JWT\Token;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The admin facade's token storage, handed to fschmtt (`Builder::withTokenStorage`) — what fschmtt's own in-memory storage
 * does, plus `invalidate()`: an admin facade request answered HTTP 401 drops the cached token, so the next facade call
 * grants anew (X-01). fschmtt re-grants only when the token's `exp` is near (`Http\Client::isAuthorized`), so a token the
 * server stopped accepting before then (revoked session, rotated realm keys, a restarted dev server) failed every admin
 * call until it expired — measured: after a 401 the next facade call sent the same token, one grant in all.
 *
 * ⚠️ The 401 call itself still fails as before — no retry, nothing resent. Only a facade call drops the token
 * (`AdminResponseBody::inFacadeCall`, judged on the sending call stack); a `raw()` request is fschmtt's own business, and the
 * token grant's failure is the auth error (`isTokenRequest`).
 *
 * @internal §4 — this type does not leave the facade.
 */
final class AdminTokenStorage implements TokenStorageInterface
{
    private ?Token $accessToken = null;

    private ?Token $refreshToken = null;

    /**
     * Stores the token with the SDK's lead (`AdminLeadToken`) — a token living 30 s or less is kept for half its lifetime
     * instead of being expired as soon as it is stored (registry `admin-lib-token-min-validity-30`).
     */
    public function storeAccessToken(Token $accessToken): void
    {
        $this->accessToken = AdminLeadToken::wrap($accessToken, time());
    }

    public function storeRefreshToken(Token $refreshToken): void
    {
        $this->refreshToken = $refreshToken;
    }

    public function retrieveAccessToken(): ?Token
    {
        return $this->accessToken;
    }

    public function retrieveRefreshToken(): ?Token
    {
        return $this->refreshToken;
    }

    /**
     * Compare-and-invalidate — drops the cache only while it still holds `$token` (the bearer the refused request sent); a
     * token stored since then is kept. The refresh token goes too: fschmtt would otherwise refresh the session the 401
     * refused instead of granting anew. Synchronous, so atomic among coroutines of one process.
     */
    public function invalidate(#[\SensitiveParameter] string $token): void
    {
        if ($this->accessToken !== null && hash_equals($this->accessToken->toString(), $token)) {
            $this->accessToken = null;
            $this->refreshToken = null;
        }
    }

    /**
     * ⚠️ The stored tokens are bearer credentials — a dump of the facade's internals must not print them.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['accessToken' => $this->accessToken === null ? null : '***', 'refreshToken' => $this->refreshToken === null ? null : '***'];
    }

    /**
     * Admin handler-stack middleware — a facade request (`AdminResponseBody::inFacadeCall`, judged when it is sent) answered
     * HTTP 401 calls `invalidate()` with the bearer it sent. Requests picked by `$isTokenRequest` (fschmtt's token grant)
     * pass untouched; the response is passed on unchanged either way.
     *
     * @param \Closure(RequestInterface): bool $isTokenRequest
     * @return \Closure(callable(RequestInterface, array<string, mixed>): PromiseInterface): (\Closure(RequestInterface, array<string, mixed>): PromiseInterface)
     */
    public function middleware(\Closure $isTokenRequest): \Closure
    {
        return fn (callable $handler): \Closure => function (RequestInterface $request, array $options) use ($handler, $isTokenRequest): PromiseInterface {
            // 보낼 때 정한다 — `AdminResponseBody` 의 파사드 판정과 같은 순간이다.
            $bearer = !$isTokenRequest($request) && AdminResponseBody::inFacadeCall() ? self::bearerOf($request) : null;
            $result = $handler($request, $options);
            $promise = $result instanceof PromiseInterface ? $result : Create::promiseFor($result);

            return $bearer === null ? $promise : $promise->then(function (mixed $response) use ($bearer): mixed {
                if ($response instanceof ResponseInterface && $response->getStatusCode() === 401) {
                    $this->invalidate($bearer);
                }

                return $response;
            });
        };
    }

    /** The b64token the request's `Authorization: Bearer` carried — trimmed of SP · HTAB (security.md 「Admin bearer grammar」). */
    private static function bearerOf(RequestInterface $request): ?string
    {
        $value = $request->getHeaderLine('Authorization');
        if (strncasecmp($value, 'Bearer ', 7) !== 0) {
            return null;
        }
        $token = trim(substr($value, 7), " \t");

        return $token === '' ? null : $token;
    }
}
