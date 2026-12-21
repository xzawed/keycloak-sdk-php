<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

/**
 * Test keys and an independent assertion verifier for the `private_key_jwt` tests. The keys are
 * `scripts/test/gen-test-pkjwt.sh`'s, committed with the marker `TESTING KEY` (secret scanners) and swapped back here.
 *
 * The verifier shares no code with the SDK's signer: RS* · ES* go through `openssl_verify` (ES* after re-encoding JWS
 * `R || S` as DER here), PS* through EMSA-PSS-VERIFY (RFC 8017 §9.1.2) written out below over the raw public operation —
 * PHP's openssl_verify has no PSS mode, and firebase/php-jwt's PS256 needs phpseclib, which is not installed.
 */
trait PrivateKeyJwtFixtures
{
    private static function pem(string $name): string
    {
        $pem = file_get_contents(__DIR__ . '/Fixtures/pkjwt/' . $name . '.pem');
        self::assertIsString($pem);

        return str_replace('TESTING KEY', 'PRIVATE KEY', $pem);
    }

    /** The private-key fixture that fits each algorithm. */
    private static function keyFor(string $alg): string
    {
        return match ($alg) {
            'ES256' => 'ec-p256',
            'ES384' => 'ec-p384',
            default => 'rsa2048',
        };
    }

    private static function publicKeyOf(string $privatePem): \OpenSSLAsymmetricKey
    {
        $priv = openssl_pkey_get_private($privatePem);
        self::assertNotFalse($priv);
        $details = openssl_pkey_get_details($priv);
        self::assertIsArray($details);
        self::assertIsString($details['key']);
        $pub = openssl_pkey_get_public($details['key']);
        self::assertNotFalse($pub);

        return $pub;
    }

    private static function b64d(string $s): string
    {
        $raw = base64_decode(strtr($s, '-_', '+/'), true);
        self::assertIsString($raw);

        return $raw;
    }

    /**
     * @return array{0: array<string, mixed>, 1: array<string, mixed>} header, claims
     */
    private static function decodeAssertion(string $jwt): array
    {
        $parts = explode('.', $jwt);
        self::assertCount(3, $parts, 'not a compact JWS');
        $header = json_decode(self::b64d($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $claims = json_decode(self::b64d($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($header);
        self::assertIsArray($claims);

        /** @var array<string, mixed> $header */
        /** @var array<string, mixed> $claims */
        return [$header, $claims];
    }

    private static function verifies(string $jwt, \OpenSSLAsymmetricKey $pub, string $alg): bool
    {
        [$h, $c, $s] = explode('.', $jwt);
        $input = $h . '.' . $c;
        $sig = self::b64d($s);
        $hash = 'sha' . substr($alg, 2);
        if (str_starts_with($alg, 'RS')) {
            return openssl_verify($input, $sig, $pub, $hash) === 1;
        }
        if (str_starts_with($alg, 'ES')) {
            $size = $alg === 'ES256' ? 32 : 48;
            if (\strlen($sig) !== 2 * $size) {
                return false;
            }

            return openssl_verify($input, self::der(substr($sig, 0, $size), substr($sig, $size)), $pub, $hash) === 1;
        }

        return self::pssVerifies($input, $sig, $pub, $hash);
    }

    private static function der(string $r, string $s): string
    {
        $int = static function (string $v): string {
            $v = ltrim($v, "\x00");
            if ($v === '' || \ord($v[0]) >= 0x80) {
                $v = "\x00" . $v;
            }

            return "\x02" . self::derLen(\strlen($v)) . $v;
        };
        $body = $int($r) . $int($s);

        return "\x30" . self::derLen(\strlen($body)) . $body;
    }

    private static function derLen(int $n): string
    {
        if ($n < 0 || $n > 0xFF) {
            throw new \LogicException("DER length {$n} needs more than one length octet");
        }

        return $n < 0x80 ? \chr($n) : "\x81" . \chr($n);
    }

    /** RSASSA-PSS-VERIFY with MGF1 = the same hash and salt length = hash length (RFC 7518 §3.5). */
    private static function pssVerifies(string $input, string $sig, \OpenSSLAsymmetricKey $pub, string $hash): bool
    {
        $details = openssl_pkey_get_details($pub);
        self::assertIsArray($details);
        $modBits = $details['bits'];
        self::assertIsInt($modBits);
        $k = intdiv($modBits + 7, 8);
        if (\strlen($sig) !== $k || !openssl_public_decrypt($sig, $m, $pub, OPENSSL_NO_PADDING)) {
            return false;
        }
        self::assertIsString($m);
        $emBits = $modBits - 1;
        $emLen = intdiv($emBits + 7, 8);
        if (ltrim(substr($m, 0, $k - $emLen), "\x00") !== '') {
            return false;
        }
        $em = substr($m, $k - $emLen);
        $mHash = hash($hash, $input, true);
        $hLen = \strlen($mHash);
        if ($em[$emLen - 1] !== "\xbc") {
            return false;
        }
        $maskedDb = substr($em, 0, $emLen - $hLen - 1);
        $h = substr($em, $emLen - $hLen - 1, $hLen);
        $topMask = 0xFF >> (8 * $emLen - $emBits);
        if ((\ord($maskedDb[0]) & ~$topMask & 0xFF) !== 0) {
            return false;
        }
        $mask = '';
        for ($i = 0; \strlen($mask) < \strlen($maskedDb); $i++) {
            $mask .= hash($hash, $h . pack('N', $i), true);
        }
        $db = $maskedDb ^ substr($mask, 0, \strlen($maskedDb));
        $db[0] = \chr(\ord($db[0]) & $topMask);
        $psLen = $emLen - $hLen - $hLen - 2;
        if (ltrim(substr($db, 0, $psLen), "\x00") !== '' || $db[$psLen] !== "\x01") {
            return false;
        }
        $salt = substr($db, $psLen + 1);

        return hash_equals($h, hash($hash, str_repeat("\x00", 8) . $mHash . $salt, true));
    }
}
