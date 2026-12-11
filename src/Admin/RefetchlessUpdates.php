<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Admin;

use Fschmtt\Keycloak\Http\Command;
use Fschmtt\Keycloak\Http\Method;
use Fschmtt\Keycloak\Representation\Client;
use Fschmtt\Keycloak\Representation\Realm;
use Fschmtt\Keycloak\Resource\Resource as FschmttResource;

/**
 * The clients and realms update as the one PUT the facade promises — the `Command` fschmtt builds, without its re-GET —
 * and the import POSTs without theirs (the facade re-reads by the encoded body id, see `importClient` · `importRealm`).
 *
 * ⚠️ fschmtt `Clients::update` and `Realms::update` follow the PUT with a GET of the id or realm name **in the body**
 * (`$updatedClient->getId()` · `$updatedRealm->getRealm()`), not the path value: a second admin request whose path segment
 * nobody encoded, and — with no id or realm name in the body — a `TypeError` after the PUT had succeeded, so the facade
 * reported `admin request failed unexpectedly` for an update that happened (measured, `AdminPathSegmentTest`). The facade
 * returns nothing (§4), so it stops at the PUT.
 *
 * Built through `Keycloak::resource()` like {@see RenamableRoles}, reusing fschmtt's token, HTTP client and serializer —
 * with the same caveat: `CommandExecutor` is fschmtt `@internal`, and the exact pin in `composer.json` is what makes it safe.
 *
 * @internal §4 — this type does not leave the facade.
 */
final class RefetchlessUpdates extends FschmttResource
{
    /** ⚠️ The representation can hold a client secret — hidden from a failure's trace arguments, as in the facade. */
    public function client(string $realm, string $clientUuid, #[\SensitiveParameter] Client $client): void
    {
        $this->commandExecutor->executeCommand(new Command(
            '/admin/realms/{realm}/clients/{clientUuid}',
            Method::PUT,
            [
                'realm' => $realm,
                'clientUuid' => $clientUuid,
            ],
            $client,
        ));
    }

    /** The POST of `Clients::import` alone — the facade re-reads by the encoded id itself. ⚠️ Hidden for the same reason. */
    public function importClient(string $realm, #[\SensitiveParameter] Client $client): void
    {
        $this->commandExecutor->executeCommand(new Command(
            '/admin/realms/{realm}/clients',
            Method::POST,
            [
                'realm' => $realm,
            ],
            $client,
        ));
    }

    /** The POST of `Realms::import` alone — the facade re-reads by the encoded realm name itself. ⚠️ Hidden for the same reason. */
    public function importRealm(#[\SensitiveParameter] Realm $realm): void
    {
        $this->commandExecutor->executeCommand(new Command(
            '/admin/realms',
            Method::POST,
            payload: $realm,
        ));
    }

    /** ⚠️ The representation can hold secrets (client, user and SMTP credentials) — hidden, as in the facade. */
    public function realm(string $realm, #[\SensitiveParameter] Realm $updated): void
    {
        $this->commandExecutor->executeCommand(new Command(
            '/admin/realms/{realm}',
            Method::PUT,
            [
                'realm' => $realm,
            ],
            $updated,
        ));
    }
}
