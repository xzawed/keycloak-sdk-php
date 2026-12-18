<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use Firebase\JWT\JWT as FbJwt;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * Token value echo: a JWT rejection from the SDK's own validator quotes no value the token chose — header kid and alg,
 * claims iss, aud, azp, payload typ, nbf — neither in the message nor anywhere in the `getPrevious()` chain, nor in
 * `(string)` of the top exception (its trace prints the first 15 bytes of each string argument). Each kind keeps its
 * own fixed text, and no message carries a CR or LF.
 */
final class TokenValueEchoTest extends TestCase
{
    private const ISS = 'https://kc:8080/realms/it-realm';

    private string $priv;

    /** @var array<string,string> */
    private array $jwk;

    protected function setUp(): void
    {
        $res = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($res);
        openssl_pkey_export($res, $priv);
        self::assertIsString($priv);
        $this->priv = $priv;
        $details = openssl_pkey_get_details($res);
        self::assertIsArray($details);
        $rsa = $details['rsa'];
        self::assertIsArray($rsa);
        $n = $rsa['n'];
        $e = $rsa['e'];
        self::assertIsString($n);
        self::assertIsString($e);
        $this->jwk = ['kty' => 'RSA', 'kid' => 'test-kid', 'use' => 'sig', 'alg' => 'RS256', 'n' => self::b64($n), 'e' => self::b64($e)];
    }

    private static function b64(string $s): string
    {
        return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    }

    private function validator(): JwtValidator
    {
        $cfg = new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'it-realm', clientId: 'it-client');
        $body = json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR);
        $http = new class ($body) implements ClientInterface {
            public function __construct(private readonly string $body) {}

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                return new Response(200, ['Content-Type' => 'application/json'], $this->body);
            }
        };
        $store = new JwksStore(self::ISS . '/protocol/openid-connect/certs', $http, new HttpFactory());

        return new JwtValidator($cfg, new OidcEndpoints($cfg), $store);
    }

    /** @return array<string,mixed> */
    private static function claims(): array
    {
        return [
            'sub' => 's1', 'iss' => self::ISS, 'aud' => ['it-client', 'account'], 'azp' => 'it-client',
            'typ' => 'Bearer', 'exp' => time() + 300, 'iat' => time(),
        ];
    }

    /** @param array<string,mixed> $claims */
    private function sign(array $claims, string $kid = 'test-kid'): string
    {
        return FbJwt::encode($claims, $this->priv, 'RS256', $kid);
    }

    /**
     * @param array<string,mixed> $header
     * @param array<string,mixed> $claims
     */
    private static function raw(array $header, array $claims): string
    {
        return self::b64(json_encode($header, JSON_THROW_ON_ERROR)) . '.'
            . self::b64(json_encode($claims, JSON_THROW_ON_ERROR)) . '.AAAA';
    }

    public function testNoRejectionQuotesAValueTheTokenChose(): void
    {
        $kidStore = $this->validator();
        $v = $this->validator();
        $cases = [
            'unknown kid after refetch' => fn () => $kidStore->validate($this->sign(self::claims(), "KIDCANARY\r\nINJECTED-LINE")),
            'unknown kid rate-limited' => fn () => $kidStore->validate($this->sign(self::claims(), "KIDCANARY2\r\nINJECTED-LINE")),
            'alg refused' => fn () => $v->validate(self::raw(['alg' => "XXALGCANARY\r\nINJ", 'kid' => 'test-kid'], self::claims())),
            'iss mismatch' => fn () => $v->validate($this->sign(['iss' => "ISSCANARY\r\nX"] + self::claims())),
            'aud mismatch' => fn () => $v->validate($this->sign(['aud' => "AUDCANARY\r\nX"] + self::claims())),
            'payload typ wrong' => fn () => $v->validate($this->sign(['typ' => "TYPCANARY\r\nX"] + self::claims())),
            'azp mismatch on the id_token path' => fn () => $v->validateIdToken(
                $this->sign(['azp' => "AZPCANARY\r\nX", 'typ' => 'ID'] + self::claims()),
                'it-client',
            ),
            // firebase quotes nbf (as a date) in its BeforeValidException message. Noon UTC, so 2100-01-01 in any zone.
            'nbf in the future' => fn () => $v->validate($this->sign(['nbf' => 4102488000] + self::claims())),
        ];

        // Every case runs and every finding is collected, so one run names all the kinds that leak.
        $failures = [];
        $tops = [];
        foreach ($cases as $name => $run) {
            try {
                $run();
                $failures[] = "$name: accepted, want a rejection";
                continue;
            } catch (\Throwable $e) {
                $top = $e->getMessage();
                if (preg_match('/[\r\n]/', $top) === 1) {
                    $failures[] = "$name: top message carries CR/LF";
                }
                $texts = [(string) $e];
                for ($c = $e; $c !== null; $c = $c->getPrevious()) {
                    $texts[] = $c->getMessage();
                }
                foreach ($texts as $i => $text) {
                    if (str_contains($text, 'CANARY') || str_contains($text, '2100-01-01')) {
                        $failures[] = "$name: chain[$i] quotes the token's value: " . addcslashes(substr($text, 0, 200), "\r\n");
                    }
                }
                if (isset($tops[$top])) {
                    $failures[] = "$name: same message as {$tops[$top]}";
                }
                $tops[$top] = $name;
            }
        }
        self::assertSame([], $failures);
        self::assertCount(\count($cases), $tops);
    }
}
