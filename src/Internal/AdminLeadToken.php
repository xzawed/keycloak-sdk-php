<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use DateTimeImmutable;
use DateTimeInterface;
use Lcobucci\JWT\Token;
use Lcobucci\JWT\Token\DataSet;
use Lcobucci\JWT\UnencryptedToken;

/**
 * An admin access token as `AdminTokenStorage` hands it to fschmtt — the token itself, except that its expiry check moves the
 * library's fixed lead to the SDK's (registry `admin-lib-token-min-validity-30`; the rule the other providers took in
 * `token-cache-margin-is-clock-skew`, Go `cacheLifetime`): the clock skew (30 s) when the token lives longer than that, else
 * half its lifetime, rounded down.
 *
 * fschmtt asks the stored token `isExpired(now + 30 s)` (`Http\Client::isAuthorized` — the `PT30S` there; fschmtt is pinned
 * exactly in composer.json) and grants anew when it says yes, so a token living 30 s or less was expired as soon as it was
 * stored and every facade call made a grant. fschmtt never reads `expires_in`: its clock is the token's `exp` against local
 * time, so the lifetime here is `exp` less the time the token is stored, in whole seconds.
 *
 * `wrap()` leaves the token as it is when the rule changes nothing — lifetime over 30 s (lead 30 s, fschmtt's own), at or
 * below 0 (not cached, as before), no `exp` (fschmtt caches it until replaced, as before) or not an `UnencryptedToken`.
 * Otherwise `isExpired($at)` answers for `$at` moved back by (30 s − lead), so fschmtt's `now + 30 s` asks about
 * `now + lead`. Everything else — `toString()` above all, the bearer fschmtt sends — is the token's own.
 *
 * ⚠️ If fschmtt's lead moves off 30 s, this lead moves with it by the difference — `AdminLibShortTokenTest` drives the real
 * stack (two facade calls on a 20 s token, one grant) and fails then.
 *
 * @internal §4 — this type does not leave the facade.
 */
final class AdminLeadToken implements Token
{
    /** fschmtt's fixed lead (`Http\Client::isAuthorized`) — and the clock skew, the lead of a token longer than it. */
    public const LIBRARY_LEAD_SECONDS = 30;

    private function __construct(
        private readonly Token $token,
        private readonly int $shiftSeconds,
    ) {}

    /** `$token` as fschmtt should see it, stored at `$now` (Unix seconds). */
    public static function wrap(Token $token, int $now): Token
    {
        if (!$token instanceof UnencryptedToken) {
            return $token;
        }
        $exp = $token->claims()->get('exp');
        if (!$exp instanceof DateTimeInterface) {
            return $token;
        }
        $lead = self::lead($exp->getTimestamp() - $now);

        return $lead >= self::LIBRARY_LEAD_SECONDS ? $token : new self($token, self::LIBRARY_LEAD_SECONDS - $lead);
    }

    /** The lead (seconds) for a token living `$lifetime` seconds — 30 above the skew or at/below 0, else half, rounded down. */
    public static function lead(int $lifetime): int
    {
        return $lifetime > self::LIBRARY_LEAD_SECONDS || $lifetime <= 0 ? self::LIBRARY_LEAD_SECONDS : intdiv($lifetime, 2);
    }

    public function isExpired(DateTimeInterface $now): bool
    {
        return $this->token->isExpired(DateTimeImmutable::createFromInterface($now)->modify('-' . $this->shiftSeconds . ' seconds'));
    }

    public function headers(): DataSet
    {
        return $this->token->headers();
    }

    public function isPermittedFor(string $audience): bool
    {
        return $this->token->isPermittedFor($audience);
    }

    public function isIdentifiedBy(string $id): bool
    {
        return $this->token->isIdentifiedBy($id);
    }

    public function isRelatedTo(string $subject): bool
    {
        return $this->token->isRelatedTo($subject);
    }

    public function hasBeenIssuedBy(string ...$issuers): bool
    {
        return $this->token->hasBeenIssuedBy(...$issuers);
    }

    public function hasBeenIssuedBefore(DateTimeInterface $now): bool
    {
        return $this->token->hasBeenIssuedBefore($now);
    }

    public function isMinimumTimeBefore(DateTimeInterface $now): bool
    {
        return $this->token->isMinimumTimeBefore($now);
    }

    public function toString(): string
    {
        return $this->token->toString();
    }

    /**
     * ⚠️ The token is a bearer credential — a dump must not print it.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['token' => '***', 'shiftSeconds' => $this->shiftSeconds];
    }
}
