<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Admin;

use Fschmtt\Keycloak\Keycloak;
use Fschmtt\Keycloak\Representation\Role;
use Fschmtt\Keycloak\Collection\RoleCollection;
use Xzawed\Keycloak\Internal\AdminResponseBody;
use Xzawed\Keycloak\Internal\EncodableBody;
use Xzawed\Keycloak\Internal\PathSegment;
use Xzawed\Keycloak\Internal\RealmSegment;

final class RolesResource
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
    public function create(#[\SensitiveParameter] Role $role): void
    {
        EncodableBody::check($role);
        ErrorTranslation::call(fn () => $this->kc->roles()->create($this->segment, $role));
    }

    /** ⚠️ The name goes into the path as one encoded segment; `.` and `..` are refused before any request ({@see PathSegment}). Same for update and delete. */
    public function get(string $roleName): Role
    {
        $name = PathSegment::of($roleName);

        return ErrorTranslation::read(AdminResponseBody::OBJECT, $this->kc->getVersion(...), fn (): Role => $this->kc->roles()->get($this->segment, $name));
    }

    public function all(): RoleCollection
    {
        return ErrorTranslation::read(AdminResponseBody::LIST, $this->kc->getVersion(...), fn (): RoleCollection => $this->kc->roles()->all($this->segment));
    }

    public function delete(string $roleName): void
    {
        $name = PathSegment::of($roleName);
        ErrorTranslation::call(fn () => $this->kc->roles()->delete($this->segment, $name));
    }

    /**
     * Updates the role, addressing it by its current name. Giving `$role` a new name makes it a rename.
     *
     * ⚠️ **It does not use fschmtt `Roles::update`** — that one builds the path from `$role->getName()`, so
     * the path and the body come from one value, and therefore a rename cannot be expressed. The 8 sister languages
     * all take two arguments (name, representation), so under §4 isomorphism, too, this side is right. For the background and the
     * replacement path, see {@see RenamableRoles}.
     */
    public function update(string $name, #[\SensitiveParameter] Role $role): void
    {
        $current = PathSegment::of($name);
        EncodableBody::check($role);
        ErrorTranslation::call(
            fn () => $this->kc->resource(RenamableRoles::class)->updateByName($this->segment, $current, $role),
        );
    }
}
