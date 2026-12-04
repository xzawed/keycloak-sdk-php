<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Jwks;

use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\Jwks\JwksStore;

/**
 * JWKS 조회 실패의 메시지가 원인을 가른다(등록부 jwks-fetch-failure-surface-divergent). 예전에는 HTTP 503 과 200 + JSON 아닌
 * 본문이 같은 문구 「JWKS response invalid」 였다. 그 문구는 접두로 남고(소비자가 그것으로 맞출 수 있다) 뒤에 상태 번호나 본문
 * 판정이 붙는다. 오류 타입은 그대로 `KeycloakTransportError` 다.
 */
final class JwksFetchFailureDetailTest extends TestCase
{
    /** 주어진 상태와 본문 하나를 돌려주는 IdP. */
    private static function idp(int $status, string $body): ClientInterface
    {
        return new class ($status, $body) implements ClientInterface {
            public function __construct(private readonly int $status, private readonly string $body) {}

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                return new Response($this->status, ['Content-Type' => 'application/json'], $this->body);
            }
        };
    }

    /** 조회 한 번이 `KeycloakTransportError` 로 거부되는지 보고 그 메시지를 돌려준다 — 다른 오류는 그대로 올라가 시험을 깬다. */
    private static function refusal(ClientInterface $http): string
    {
        $store = new JwksStore('http://kc/certs', $http, new HttpFactory());
        try {
            $store->getKeyByKid('k1');
        } catch (KeycloakTransportError $e) {
            return $e->getMessage();
        }
        self::fail('the JWKS fetch should have been refused');
    }

    public function testAnErrorStatusCarriesItsNumberAfterTheExistingText(): void
    {
        $message = self::refusal(self::idp(503, '{"error":"temporarily_unavailable"}'));
        self::assertStringStartsWith('JWKS response invalid', $message);
        self::assertStringContainsString('JWKS response invalid: HTTP 503', $message);
    }

    public function testABodyThatIsNotAJwkSetSaysSoAfterTheExistingText(): void
    {
        $message = self::refusal(self::idp(200, 'not json'));
        self::assertStringStartsWith('JWKS response invalid', $message);
        self::assertStringContainsString('JWKS response invalid: body is not a JWK set', $message);
    }

    /** 상태를 먼저 본다 — JSON 이 아닌 오류 본문도 상태로 말한다(본문 판정으로 새면 둘이 다시 같은 문구가 된다). */
    public function testAnErrorStatusWithABodyThatIsNotJsonIsReportedByItsStatus(): void
    {
        $message = self::refusal(self::idp(502, '<html>bad gateway</html>'));
        self::assertStringContainsString('JWKS response invalid: HTTP 502', $message);
        self::assertStringNotContainsString('body is not a JWK set', $message);
    }

    public function testTheStatusAndTheBodyFailuresNoLongerShareOneMessage(): void
    {
        self::assertNotSame(
            self::refusal(self::idp(503, '{"error":"temporarily_unavailable"}')),
            self::refusal(self::idp(200, 'not json')),
        );
    }
}
