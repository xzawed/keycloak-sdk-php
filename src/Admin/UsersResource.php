<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Admin;

use Fschmtt\Keycloak\Keycloak;
use Fschmtt\Keycloak\Http\Criteria;
use Fschmtt\Keycloak\Representation\User;
use Fschmtt\Keycloak\Collection\UserCollection;
use Xzawed\Keycloak\Internal\AdminResponseBody;
use Xzawed\Keycloak\Internal\EncodableBody;
use Xzawed\Keycloak\Internal\PathSegment;

final class UsersResource
{
    /**
     * @param Keycloak $kc Used as-is, including the redirect setting of the HTTP client it was built with. ⚠️ A `Builder`
     *   given no client, or `withHttpClient(new \GuzzleHttp\Client())`, follows redirects with Guzzle's default
     *   (`allow_redirects`: up to 5), to another origin as well: a 307 or 308 on `create()` or `update()` sends the user
     *   representation again. Guzzle drops the bearer on a cross-origin redirect, not the body. Build it with
     *   `withHttpClient(new \GuzzleHttp\Client(['allow_redirects' => false]))`, as the admin facade of
     *   `KeycloakClient::create()` does.
     */
    public function __construct(private readonly Keycloak $kc, private readonly string $realm) {}

    /**
     * ⚠️ The fschmtt client holds the credentials, so a dump printed the client secret verbatim (measured 2026-09-26).
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['realm' => $this->realm];
    }

    /**
     * To get the id after creating, follow up with a search (fschmtt create is void).
     *
     * ⚠️ The representation being sent can hold secrets (credentials) — it is hidden so it is not printed as a trace
     * argument of a failure error (update too).
     */
    public function create(#[\SensitiveParameter] User $user): void
    {
        EncodableBody::check($user);
        ErrorTranslation::call(fn () => $this->kc->users()->create($this->realm, $user));
    }

    /** ⚠️ The id goes into the path as one encoded segment; `.` and `..` are refused before any request ({@see PathSegment}). Same for update and delete. */
    public function get(string $userId): User
    {
        $id = PathSegment::of($userId);

        return ErrorTranslation::read(AdminResponseBody::OBJECT, $this->kc->getVersion(...), fn (): User => $this->kc->users()->get($this->realm, $id));
    }

    /**
     * void — the sister languages (Java/Kotlin/Python/Node/Go/Ruby/.NET) all return no value.
     * fschmtt Users::update is void too, so there is nothing to discard.
     */
    public function update(string $userId, #[\SensitiveParameter] User $user): void
    {
        $id = PathSegment::of($userId);
        EncodableBody::check($user);
        ErrorTranslation::call(fn () => $this->kc->users()->update($this->realm, $id, $user));
    }

    /** ⚠️ The search criteria go into the query — just as the cause copy strips the URL's query, they are hidden from a failure error's trace arguments too (findIdByUsername as well). */
    public function search(#[\SensitiveParameter] ?Criteria $criteria = null): UserCollection
    {
        return ErrorTranslation::read(AdminResponseBody::LIST, $this->kc->getVersion(...), fn (): UserCollection => $this->kc->users()->search($this->realm, $criteria));
    }

    public function delete(string $userId): void
    {
        $id = PathSegment::of($userId);
        ErrorTranslation::call(fn () => $this->kc->users()->delete($this->realm, $id));
    }

    /** Convenience: looks up a created user's id by username (needed because create is void). */
    public function findIdByUsername(#[\SensitiveParameter] string $username): ?string
    {
        $found = $this->search(new Criteria(['username' => $username, 'exact' => true]));

        return $found->first()?->getId();
    }
}
