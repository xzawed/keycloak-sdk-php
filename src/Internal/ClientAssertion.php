<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\ClientAuthentication;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * The `private_key_jwt` client authentication of every request that identifies the client: the two form fields
 * `client_assertion_type` + `client_assertion` (RFC 7523 §2.2), with a new assertion signed for each request — never cached,
 * never reused. Its `aud` is the realm issuer the SDK validates tokens against (`OidcEndpoints::issuer()` — the frontendUrl
 * one when set): Keycloak 26.6 accepts the public issuer, the token and the introspection endpoint, and refuses an issuer
 * built from an internal URL it does not know as its own. @internal
 */
final class ClientAssertion
{
    public const TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    /**
     * The two form fields to add, or `[]` when the config does not authenticate by `private_key_jwt`.
     *
     * @return array<string, string>
     * @throws \Xzawed\Keycloak\Exception\KeycloakAuthError when signing fails (it should not after validation)
     */
    public static function fields(KeycloakConfig $config, string $audience): array
    {
        $key = self::keyOf($config->clientAuthentication());
        if ($key === null) {
            return [];
        }

        return ['client_assertion_type' => self::TYPE, 'client_assertion' => $key->sign($config->clientId, $audience)];
    }

    /**
     * The admin lane: fschmtt builds its token grants (client_credentials and its refresh) itself and has no client-assertion
     * option, so this Guzzle middleware **sets** the two fields on each grant's form body — any field of the same name the
     * body already had is replaced, never repeated — and signs a new assertion for each grant. Other requests pass as they
     * are. A config that is not `private_key_jwt` gets a middleware that adds nothing (the handler itself) — so `AdminClient`
     * pushes it unconditionally, with no branch an integration run against a secret client would leave unreached.
     *
     * @param \Closure(RequestInterface): bool $isTokenGrant
     * @return \Closure(callable): callable
     */
    public static function grantMiddleware(KeycloakConfig $config, \Closure $isTokenGrant): \Closure
    {
        if (self::keyOf($config->clientAuthentication()) === null) {
            return static fn (callable $handler): callable => $handler;
        }
        $audience = (new OidcEndpoints($config))->issuer();

        return static fn (callable $handler): \Closure => static function (RequestInterface $request, array $options) use ($handler, $isTokenGrant, $config, $audience): mixed {
            if ($isTokenGrant($request)) {
                $request = self::withFields($request, self::fields($config, $audience));
            }

            return $handler($request, $options);
        };
    }

    /**
     * The form body with `$fields` set: pairs whose (decoded) name is one of theirs are dropped, then theirs appended.
     *
     * @param array<string, string> $fields
     */
    private static function withFields(RequestInterface $request, array $fields): RequestInterface
    {
        $body = (string) $request->getBody();
        $kept = array_filter(
            $body === '' ? [] : explode('&', $body),
            static fn (string $pair): bool => !\array_key_exists(urldecode(explode('=', $pair, 2)[0]), $fields),
        );
        $body = implode('&', [...$kept, http_build_query($fields)]);

        return $request->withBody(Utils::streamFor($body))->withHeader('Content-Length', (string) \strlen($body));
    }

    private static function keyOf(?ClientAuthentication $auth): ?ClientAssertionKey
    {
        // `ClientAuthentication` keeps its key private — no public accessor hands the signer to a consumer.
        return $auth === null ? null : (fn (): ?ClientAssertionKey => $this->key)->call($auth);
    }
}
