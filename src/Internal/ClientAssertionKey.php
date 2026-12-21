<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use Xzawed\Keycloak\Exception\KeycloakAuthError;
use Xzawed\Keycloak\Exception\KeycloakConfigError;

/**
 * The parsed private key of `ClientAuthentication::privateKeyJwt()` and the signer of its client assertions
 * (RFC 7523 §2.2 · OIDC Core §9 `private_key_jwt`). @internal
 *
 * The PEM is parsed once, here, and not kept — only the opaque `\OpenSSLAsymmetricKey` is, which the dump family prints as
 * an empty object and `serialize()` refuses (PHP: "Serialization of 'OpenSSLAsymmetricKey' is not allowed").
 *
 * ⚠️ The JWT is built and signed here, not by firebase/php-jwt: 7.3 has no PS384 · PS512, and its PS256 needs
 * phpseclib, which this package does not require. Signing uses only ext-openssl — `openssl_sign` for RS* and ES* (the DER
 * ECDSA signature re-encoded as JWS `R || S`, RFC 7518 §3.4) and EMSA-PSS (RFC 8017 §9.1.1, MGF1 with the same hash,
 * salt length = hash length as RFC 7518 §3.5 requires) over a raw RSA operation for PS*.
 */
final class ClientAssertionKey
{
    /**
     * The JWS algorithms every SDK of the nine offers — exact, case-sensitive. ES512 is not one: not all nine can sign with
     * P-521 (adding it later is not a breaking change).
     */
    public const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384'];

    /** Lifetime of one assertion, seconds — the same in the nine. */
    public const LIFETIME = 60;

    public const SIGNING_FAILED = 'private_key_jwt client assertion could not be signed';

    /** ES* — curve (OpenSSL short name) and the byte length of each of R and S. */
    private const CURVES = ['ES256' => ['prime256v1', 32], 'ES384' => ['secp384r1', 48]];

    private const HASHES = ['256' => 'sha256', '384' => 'sha384', '512' => 'sha512'];

    private function __construct(
        private readonly \OpenSSLAsymmetricKey $key,
        private readonly string $algorithm,
        private readonly ?string $keyId,
    ) {}

    /**
     * Validates in the pinned order — a value breaking several rules gets the first rule's message — and never quotes the
     * PEM. @throws KeycloakConfigError
     */
    public static function parse(#[\SensitiveParameter] string $privateKeyPem, string $algorithm, ?string $keyId): self
    {
        if (!\in_array($algorithm, self::ALGORITHMS, true)) {
            throw new KeycloakConfigError('private_key_jwt algorithm must be one of ' . implode(', ', self::ALGORITHMS));
        }
        $key = self::pkcs8($privateKeyPem);
        $details = $key === null ? false : openssl_pkey_get_details($key);
        if ($key === null || !\is_array($details)) {
            throw new KeycloakConfigError('private_key_jwt key must be an unencrypted PKCS#8 PEM private key (convert with: openssl pkcs8 -topk8 -nocrypt)');
        }
        $type = $details['type'] ?? null;
        $curve = self::CURVES[$algorithm] ?? null;
        if ($curve !== null) {
            $ec = $details['ec'] ?? null;
            $matches = $type === OPENSSL_KEYTYPE_EC && \is_array($ec) && ($ec['curve_name'] ?? null) === $curve[0];
        } else {
            $matches = $type === OPENSSL_KEYTYPE_RSA;
        }
        if (!$matches) {
            throw new KeycloakConfigError('private_key_jwt key does not match algorithm ' . $algorithm);
        }
        if ($type === OPENSSL_KEYTYPE_RSA && ($details['bits'] ?? 0) < 2048) {
            throw new KeycloakConfigError('private_key_jwt RSA key must be at least 2048 bits');
        }
        if ($keyId === '') {
            throw new KeycloakConfigError('private_key_jwt keyId must not be empty');
        }

        return new self($key, $algorithm, $keyId);
    }

    /**
     * Exactly one `PRIVATE KEY` block (surrounding whitespace allowed) that OpenSSL reads without a passphrase — else null.
     * The label decides PKCS#8: PKCS#1 `RSA PRIVATE KEY`, SEC1 `EC PRIVATE KEY` and `ENCRYPTED PRIVATE KEY` are other labels.
     */
    private static function pkcs8(#[\SensitiveParameter] string $pem): ?\OpenSSLAsymmetricKey
    {
        $pem = trim($pem);
        if (preg_match('/\A-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+\/=\r\n]+-----END PRIVATE KEY-----\z/', $pem) !== 1) {
            return null;
        }
        $key = openssl_pkey_get_private($pem);
        while (openssl_error_string() !== false) {
            // drain OpenSSL's error queue — a later openssl_* call must not report this parse's errors
        }

        return $key === false ? null : $key;
    }

    public function algorithm(): string
    {
        return $this->algorithm;
    }

    public function keyId(): ?string
    {
        return $this->keyId;
    }

    /**
     * A new assertion: header `alg` (+ `kid` when set); claims exactly iss = sub = client id, aud = `$audience` (one string),
     * jti = a UUIDv4 (122 random bits), iat = now, exp = iat + 60. Never cached — each call signs anew.
     *
     * @throws KeycloakAuthError `private_key_jwt client assertion could not be signed` — no cause, no key material
     */
    public function sign(string $clientId, string $audience): string
    {
        $header = ['alg' => $this->algorithm] + ($this->keyId === null ? [] : ['kid' => $this->keyId]);
        $iat = time();
        $claims = [
            'iss' => $clientId,
            'sub' => $clientId,
            'aud' => $audience,
            'jti' => self::uuid4(),
            'iat' => $iat,
            'exp' => $iat + self::LIFETIME,
        ];
        try {
            $input = self::b64(json_encode($header, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR))
                . '.' . self::b64(json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        } catch (\JsonException) {
            throw new KeycloakAuthError(self::SIGNING_FAILED);   // a client id that is not UTF-8
        }
        $signature = $this->signature($input);
        while (openssl_error_string() !== false) {
            // drain — see pkcs8()
        }
        if ($signature === null) {
            throw new KeycloakAuthError(self::SIGNING_FAILED);
        }

        return $input . '.' . self::b64($signature);
    }

    private function signature(string $input): ?string
    {
        $hash = self::HASHES[substr($this->algorithm, 2)];
        if (str_starts_with($this->algorithm, 'PS')) {
            return $this->pss($input, $hash);
        }
        $der = '';
        // `@`: a failure is the SDK error below — not also a PHP warning
        if (!@openssl_sign($input, $der, $this->key, $hash) || !\is_string($der)) {
            return null;
        }
        if (str_starts_with($this->algorithm, 'RS')) {
            return $der;
        }

        return self::jwsEcdsa($der, self::CURVES[$this->algorithm][1]);
    }

    /** RSASSA-PSS-SIGN (RFC 8017 §8.1.1): EMSA-PSS-ENCODE with emBits = modBits − 1, then the raw RSA private operation. */
    private function pss(string $input, string $hash): ?string
    {
        $details = openssl_pkey_get_details($this->key);
        $rsa = \is_array($details) && \is_array($details['rsa'] ?? null) ? $details['rsa'] : null;
        $n = \is_array($rsa) && \is_string($rsa['n'] ?? null) ? ltrim($rsa['n'], "\x00") : '';
        if ($n === '') {
            return null;
        }
        $k = \strlen($n);
        $modBits = 8 * $k - (8 - \strlen(decbin(\ord($n[0]))));
        $emBits = $modBits - 1;
        $emLen = intdiv($emBits + 7, 8);
        $mHash = hash($hash, $input, true);
        $hLen = \strlen($mHash);
        $sLen = $hLen;   // emLen ≥ hLen + sLen + 2 holds: the key has ≥ 2048 bits (`parse`), so emLen ≥ 256 > 2·64 + 2
        $salt = random_bytes($sLen);
        $h = hash($hash, str_repeat("\x00", 8) . $mHash . $salt, true);
        $db = str_repeat("\x00", $emLen - $sLen - $hLen - 2) . "\x01" . $salt;
        $maskedDb = $db ^ self::mgf1($h, $emLen - $hLen - 1, $hash);
        // Clear the leftmost 8·emLen − emBits bits.
        $maskedDb[0] = \chr(\ord($maskedDb[0]) & (0xFF >> (8 * $emLen - $emBits)));
        $em = str_pad($maskedDb . $h . "\xbc", $k, "\x00", STR_PAD_LEFT);
        $signature = '';
        // `@`: as in signature()
        if (!@openssl_private_encrypt($em, $signature, $this->key, OPENSSL_NO_PADDING) || !\is_string($signature)) {
            return null;
        }

        return $signature;
    }

    /** MGF1 (RFC 8017 §B.2.1). */
    private static function mgf1(string $seed, int $length, string $hash): string
    {
        $t = '';
        for ($counter = 0; \strlen($t) < $length; $counter++) {
            $t .= hash($hash, $seed . pack('N', $counter), true);
        }

        return substr($t, 0, $length);
    }

    /**
     * OpenSSL's ECDSA signature `SEQUENCE { INTEGER r, INTEGER s }` (DER) → JWS `R || S`, each left-padded to `$size`
     * bytes (RFC 7518 §3.4). Every length is in DER short form: a P-256 or P-384 signature is well under 128 bytes.
     */
    private static function jwsEcdsa(string $der, int $size): string
    {
        $rLen = \ord($der[3]);
        $r = substr($der, 4, $rLen);
        $s = substr($der, 6 + $rLen, \ord($der[5 + $rLen]));

        return str_pad(ltrim($r, "\x00"), $size, "\x00", STR_PAD_LEFT) . str_pad(ltrim($s, "\x00"), $size, "\x00", STR_PAD_LEFT);
    }

    /** RFC 4122 version-4 UUID text — 122 random bits. */
    private static function uuid4(): string
    {
        $b = random_bytes(16);
        $b[6] = \chr((\ord($b[6]) & 0x0F) | 0x40);
        $b[8] = \chr((\ord($b[8]) & 0x3F) | 0x80);
        $hex = bin2hex($b);

        return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
    }

    private static function b64(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** @return array<string, mixed> the dump family shows the algorithm and key id — never the key */
    public function __debugInfo(): array
    {
        return ['algorithm' => $this->algorithm, 'keyId' => $this->keyId];
    }
}
