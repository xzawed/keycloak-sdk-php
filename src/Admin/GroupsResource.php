<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Admin;

use Fschmtt\Keycloak\Keycloak;
use Fschmtt\Keycloak\Representation\Group;
use Fschmtt\Keycloak\Collection\GroupCollection;
use Xzawed\Keycloak\Internal\AdminResponseBody;
use Xzawed\Keycloak\Internal\EncodableBody;
use Xzawed\Keycloak\Internal\PathSegment;
use Xzawed\Keycloak\Internal\RealmSegment;

final class GroupsResource
{
    /** The realm as it goes into the admin path — see {@see UsersResource::__construct()}. */
    private readonly string $segment;

    /**
     * @param Keycloak $kc Used as-is, including the redirect setting of the HTTP client it was built with — see
     *   {@see UsersResource::__construct()}. Build it with
     *   `withHttpClient(new \GuzzleHttp\Client(['allow_redirects' => false]))`, as the admin facade of
     *   `KeycloakClient::create()` does.
     * @param string $realm The realm NAME, sent as its issuer segment — see {@see UsersResource::__construct()}.
     */
    public function __construct(private readonly Keycloak $kc, private readonly string $realm)
    {
        $this->segment = RealmSegment::of($realm);
    }

    /**
     * ⚠️ The fschmtt client holds the credentials, so a dump printed the client secret verbatim (measured 2026-09-26).
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['realm' => $this->realm];
    }

    /** ⚠️ The representation being sent is hidden (update too) — so it is not printed as a trace argument of a failure error (the same rule as `UsersResource::create`). */
    public function create(#[\SensitiveParameter] Group $group): void
    {
        EncodableBody::check($group);
        ErrorTranslation::call(fn () => $this->kc->groups()->create($this->segment, $group));
    }

    /** ⚠️ The id goes into the path as one encoded segment; `.` and `..` are refused before any request ({@see PathSegment}). Same for update and delete. */
    public function get(string $groupId): Group
    {
        $id = PathSegment::of($groupId);

        return ErrorTranslation::read(AdminResponseBody::OBJECT, $this->kc->getVersion(...), fn (): Group => $this->kc->groups()->get($this->segment, $id));
    }

    public function all(): GroupCollection
    {
        return ErrorTranslation::read(AdminResponseBody::LIST, $this->kc->getVersion(...), fn (): GroupCollection => $this->kc->groups()->all($this->segment));
    }

    public function delete(string $groupId): void
    {
        $id = PathSegment::of($groupId);
        ErrorTranslation::call(fn () => $this->kc->groups()->delete($this->segment, $id));
    }

    /** void — fschmtt Groups::update is void too. Isomorphic with the sister languages. */
    public function update(string $groupId, #[\SensitiveParameter] Group $group): void
    {
        $id = PathSegment::of($groupId);
        EncodableBody::check($group);
        ErrorTranslation::call(fn () => $this->kc->groups()->update($this->segment, $id, $group));
    }
}
