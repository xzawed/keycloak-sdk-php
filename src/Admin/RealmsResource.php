<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Admin;

use Fschmtt\Keycloak\Collection\RealmCollection;
use Fschmtt\Keycloak\Http\Criteria;
use Fschmtt\Keycloak\Keycloak;
use Fschmtt\Keycloak\Representation\Realm;
use Xzawed\Keycloak\Internal\AdminResponseBody;
use Xzawed\Keycloak\Internal\EncodableBody;
use Xzawed\Keycloak\Internal\PathSegment;

final class RealmsResource
{
    /**
     * @param Keycloak $kc Used as-is, including the redirect setting of the HTTP client it was built with — see
     *   {@see UsersResource::__construct()}. Build it with
     *   `withHttpClient(new \GuzzleHttp\Client(['allow_redirects' => false]))`, as the admin facade of
     *   `KeycloakClient::create()` does.
     */
    public function __construct(private readonly Keycloak $kc) {}

    /**
     * ⚠️ The fschmtt client holds the credentials, so a dump printed the client secret verbatim (measured 2026-09-26).
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [];
    }

    /** ⚠️ The realm name goes into the path as one encoded segment; `.` and `..` are refused before any request ({@see PathSegment}). Same for update and delete. */
    public function get(string $realm): Realm
    {
        $name = PathSegment::of($realm);

        return ErrorTranslation::read(AdminResponseBody::OBJECT, $this->kc->getVersion(...), fn (): Realm => $this->kc->realms()->get($name));
    }

    /** Isomorphic with ClientsResource::all() — named all, returns *Collection, optional Criteria (it goes into the query, so it is hidden too). */
    public function all(#[\SensitiveParameter] ?Criteria $criteria = null): RealmCollection
    {
        return ErrorTranslation::read(AdminResponseBody::LIST, $this->kc->getVersion(...), fn (): RealmCollection => $this->kc->realms()->all($criteria));
    }

    /**
     * import (not create) — the re-GET goes by the **body** realm name, as one encoded segment like {@see get()}; `.` and
     * `..` are refused before the POST ({@see PathSegment}). With no name in the body the fschmtt import runs unchanged.
     *
     * ⚠️ The representation being sent can hold secrets (client, user and SMTP credentials) — it is hidden so it is not
     * printed as a trace argument of a failure error (update too).
     */
    public function import(#[\SensitiveParameter] Realm $realm): Realm
    {
        EncodableBody::check($realm);
        $name = $realm->getRealm();
        if ($name === null) {
            return ErrorTranslation::call(fn (): Realm => $this->kc->realms()->import($realm));
        }
        PathSegment::of($name);
        ErrorTranslation::call(fn () => $this->kc->resource(RefetchlessUpdates::class)->importRealm($realm));

        return $this->get($name);
    }

    public function delete(string $realm): void
    {
        $name = PathSegment::of($realm);
        ErrorTranslation::call(fn () => $this->kc->realms()->delete($name));
    }

    /**
     * void — the one PUT, without fschmtt Realms::update's re-GET (by the realm name in the body — see
     * {@see RefetchlessUpdates}; the same decision as ClientsResource::update). import is
     * POST + re-fetch (create) and this one is a PUT, so it is named update.
     */
    public function update(string $realm, #[\SensitiveParameter] Realm $updated): void
    {
        $name = PathSegment::of($realm);
        EncodableBody::check($updated);
        ErrorTranslation::call(fn () => $this->kc->resource(RefetchlessUpdates::class)->realm($name, $updated));
    }
}
