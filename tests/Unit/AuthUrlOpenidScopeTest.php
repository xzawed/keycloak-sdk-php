<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Xzawed\Keycloak\AuthClient;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * 인가 URL 의 scope 는 늘 정확한 `openid` 를 맨 앞에 한 번 싣는다 — 등록부 nonce-exchange-needs-openid-scope.
 * openid 가 없으면 Keycloak 이 id_token 을 주지 않아, 늘 만드는 nonce 로 교환하면 늘 실패했다. 아홉 언어가 같은 문자열:
 * openid 를 맨 앞에 한 번, 이어서 공백으로 나눈 토큰을 순서대로(빈 토큰·openid 제외). Rust 는 openidconnect 가 맨 앞에 붙인다.
 */
final class AuthUrlOpenidScopeTest extends TestCase
{
    public function testAuthUrlOpenidScopeIsSentFirstExactlyOnce(): void
    {
        /** @var list<array{?list<string>, string}> $cases */
        $cases = [
            [null, 'openid'],
            [[], 'openid'],
            [['profile'], 'openid profile'],
            [['openid', 'profile'], 'openid profile'],
            [['profile', 'openid', 'email'], 'openid profile email'],
            [['openid profile'], 'openid profile'],
            [['OPENID'], 'openid OPENID'],
        ];
        $wrong = [];
        foreach ($cases as [$scopes, $want]) {
            $got = $this->scopeParams($scopes);
            if ($got !== [$want]) {
                $wrong[] = json_encode($scopes) . ' → ' . json_encode($got) . ", want {$want}";
            }
        }
        self::assertSame([], $wrong);
    }

    /**
     * @param ?list<string> $scopes
     *
     * @return list<string>
     */
    private function scopeParams(?array $scopes): array
    {
        $cfg = $scopes === null
            ? new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'r', clientId: 'app', redirectUri: 'https://app/cb')
            : new KeycloakConfig(serverUrl: 'https://kc:8080', realm: 'r', clientId: 'app', scopes: $scopes, redirectUri: 'https://app/cb');
        $endpoints = new OidcEndpoints($cfg);
        $noHttp = new class () implements ClientInterface {
            public function sendRequest(RequestInterface $r): ResponseInterface
            {
                throw new \RuntimeException('no request is expected');
            }
        };
        $validator = new JwtValidator($cfg, $endpoints, new JwksStore($endpoints->jwks(), $noHttp, new HttpFactory()));
        $url = (new AuthClient($cfg, $endpoints, $validator, new Client()))->createAuthorizationRequest()->url;
        $query = parse_url($url, PHP_URL_QUERY);
        self::assertIsString($query);
        $found = [];
        foreach (explode('&', $query) as $pair) {
            if (str_starts_with($pair, 'scope=')) {
                $found[] = rawurldecode(str_replace('+', ' ', substr($pair, 6)));
            }
        }

        return $found;
    }
}
