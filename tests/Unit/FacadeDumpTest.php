<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit;

use Firebase\JWT\JWT as FbJwt;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Exception\ClientException;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\ServerException;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Xzawed\Keycloak\Admin\ErrorTranslation;
use Xzawed\Keycloak\AuthClient;
use Xzawed\Keycloak\ClientAuthentication;
use Xzawed\Keycloak\ClientCredentialsTokenProvider;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\JwtValidator;
use Xzawed\Keycloak\KeycloakClient;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\OidcEndpoints;

/**
 * 바닥 계약(기본 표현이 비밀을 찍지 않는다)을 **손으로 고른 값 타입이 아니라 도달 가능한 객체 전부**에
 * 건다. `DumpMaskingTest` 는 값 타입 넷을 재는데, 실측(2026-09-26)으로 그 밖의 **파사드**가 새고 있었다:
 * `KeycloakClient`·`AuthClient` 의 `var_dump`·`print_r` 가 클라이언트 시크릿과 살아 있는 PKCE verifier 를,
 * `AdminClient` 가 시크릿을 원문으로 찍었다(중첩된 하위 라이브러리 객체를 덤프가 그대로 따라간다).
 *
 * ⚠️ **새 자리를 스스로 찾는 것이 요점이다**(등록부 `guard-detection-surface-hand-narrowed`). 검사 대상은
 * (1) 공개 API 로 만든 뿌리에서 리플렉션으로 **닿는 이 SDK 의 객체 전부**이고, (2) `php/src` 를 훑어 얻은
 * **클래스 선언 전수**가 그 걷기에 걸렸는지 대조한다. 인스턴스 상태가 없는 클래스(정적 도우미)는 규칙으로
 * 빠지고, 그 밖의 면제는 이유와 함께 아래 표에 적는다. Go 의 `facade_dump_test.go` 와 같은 모양이다.
 *
 * ⚠️ 예외는 `var_dump` 가 **트레이스 인자까지** 찍는다 — `#[\SensitiveParameter]` 가 빠진 자리가 여기서도
 * 드러난다(`zend.exception_ignore_args=0` 에서 잰다. 운영 php.ini 는 1 이라 인자를 안 모은다).
 *
 * ⚠️ 비밀 이름의 프로퍼티가 빈 값으로만 닿으면 실패한다(등록부 `facade-dump-reached-empty-secret-field`). 카나리아 검사는
 * 뿌리가 채운 값만 본다 — 아무 뿌리도 채우지 않는 새 비밀 프로퍼티는 빈 값으로 찍혀 아무것도 증명하지 못한 채 초록이었다.
 * 그래서 걷기가 SDK 클래스가 선언한 프로퍼티마다(`\Exception` 같은 SDK 밖 조상의 것은 빼고) 「비지 않은 값을 쥔 인스턴스를
 * 봤는가」를 적고(`record`, 초기화되지 않은 타입 프로퍼티는 빈 값), 이름이 비밀을 뜻하는데 닿은 인스턴스가 전부 빈 값이면
 * 실패한다 — 뿌리에서 카나리아로 채우거나 `EMPTY_SECRET_EXEMPT` 에 이유와 함께 적는다. 한계: 비밀 이름의 프로퍼티가 비지 않은
 * 자리표시 값을 쥐면, 비밀이 순한 이름의 프로퍼티에 들면, 인코딩된(base64 등) 비밀이면 이 검사는 못 본다.
 *
 * ⚠️ 한계: 카나리아는 뿌리를 만드는 호출이 흘려 넣은 비밀뿐이다. `var_export` 는 `__debugInfo` 를 타지 않아
 * 여기서 재지 않는다(`php/README.md` 가 그 경계를 적는다).
 */
final class FacadeDumpTest extends TestCase
{
    private const SECRET = 'CANARY-DUMP-CLIENT-SECRET';
    private const ACCESS = 'CANARY-DUMP-ACCESS-TOKEN';
    private const REFRESH = 'CANARY-DUMP-REFRESH-TOKEN';
    private const ID = 'CANARY-DUMP-ID-TOKEN';
    private const GARBAGE = 'CANARY-DUMP-GARBAGE-TOKEN';
    private const PASSWORD = 'CANARY-DUMP-ADMIN-PASSWORD';
    private const SERVER = 'https://kc.test';

    /** 걷기에 안 닿아도 되는 클래스와 그 이유. ⚠️ 이유 없는 면제는 넣지 않는다. */
    private const EXEMPT = [
        \Xzawed\Keycloak\Admin\RenamableRoles::class => 'RolesResource::update 안에서 만들어 곧바로 버린다 — 반환·보관되지 않아 '
            . '소비자가 쥘 수 없다. 직접 만드는 길은 raw() 경유 fschmtt 표면이다(§4(b) 탈출구).',
        \Xzawed\Keycloak\Admin\RefetchlessUpdates::class => 'ClientsResource::update · RealmsResource::update 안에서 만들어 곧바로 버린다 — '
            . 'RenamableRoles 와 같은 이유(반환·보관되지 않아 소비자가 쥘 수 없다).',
        \Xzawed\Keycloak\Internal\ResponseTooLarge::class => '토큰 응답 상한의 운반체 — league 스택 안(PkceKeycloakProvider)에서만 던지고 '
            . 'SDK 경계(AuthClient::getAccessToken)가 받아 원인 없는 KeycloakTransportError 로 바꾼다. 그 프로바이더는 AuthClient 가 private 로만 '
            . '쥐어 탈출구가 없으므로 소비자가 쥘 수 없다(TokenResponseCapTest::testABodyOneByteOverTheCapFails 가 경계 밖 예외의 타입과 원인 '
            . '없음을 잰다). admin 레인은 raw() 가 하위 오류를 내보내므로 이것을 쓰지 않고 Guzzle RequestException 을 던진다'
            . '(TokenResponseCapTest::testAdminRawGetsLowerLibraryErrorsWhileTheFacadeKeepsItsError).',
        \Xzawed\Keycloak\Internal\ResponseStalled::class => '토큰 응답 판독기가 끝을 알리기 전에 막혔다는 운반체 — TokenResponseCap::read 가 '
            . '던지고 그것을 부르는 자리가 전부 받아 바꾼다: introspect·logout·ClientCredentialsTokenProvider 와 AuthClient::getAccessToken(league 레인)은 '
            . '원인 없는 KeycloakTransportError 로, admin 미들웨어는 상한 거부와 같은 Guzzle RequestException 으로. 그래서 소비자가 쥘 수 없다'
            . '(TokenResponseCapTest::testAStalledBodyFailsClosedOnEveryLaneWithoutACause 가 여덟 칸의 예외 타입과 원인 없음을 잰다).',
        \Xzawed\Keycloak\Internal\TokenResponseUnusable::class => 'access_token 없는 토큰 응답의 운반체 — league 스택 안'
            . '(PkceKeycloakProvider::createAccessToken)에서만 던지고 SDK 경계(AuthClient::getAccessToken)가 받아 원인 없는 KeycloakAuthError 로 '
            . '바꾼다. 그 프로바이더는 AuthClient 가 private 로만 쥐어 소비자가 쥘 수 없다(MalformedTokenResponseTest 의 b4 행이 네 호출의 분류를 잰다).',
        \Xzawed\Keycloak\Internal\AdminLeadToken::class => 'AdminTokenStorage::storeAccessToken 이 fschmtt 의 토큰 부여 뒤에만 만들어 그 '
            . '저장소에만 둔다 — 뿌리는 admin 요청을 내지 않는다(EMPTY_SECRET_EXEMPT 의 AdminTokenStorage.accessToken 과 같은 이유). 그 덤프가 '
            . '토큰을 찍지 않음은 AdminLibShortTokenTest::testAdminLibShortTokenDumpPrintsNoToken 이 잰다.',
        \Xzawed\Keycloak\Internal\TokenResponseRefused::class => '끝까지 왔지만 거부한 토큰 응답의 운반체(league 가 받지 않는 expires_in · '
            . '풀 수 없는 content-coding) — TokenResponseUnusable 과 같은 자리(PkceKeycloakProvider 의 createAccessToken · getResponse)에서만 '
            . '던지고 같은 경계가 원인 없는 KeycloakAuthError 로 바꾼다. 소비자가 쥘 수 없다(MalformedTokenResponseTest 의 c · y 행이 분류를 잰다).',
        \Xzawed\Keycloak\Internal\CaOnlyCurlFactory::class => 'HttpOptions::stack 이 tlsCaFile 일 때 Guzzle 의 CurlHandler · CurlMultiHandler '
            . '안에만 넣는다 — 걷기는 SDK 밖 객체(Guzzle 클라이언트)에서 멈추므로 닿지 않는다. 쥐는 상태는 안쪽 CurlFactory 와 CA 파일 '
            . '경로(비밀이 아니다)뿐이고 SDK 가 그것을 돌려주는 메서드는 없다. 모양과 동작은 MtlsTest 가 잰다.',
    ];

    /**
     * 알려진 누출 — `"뿌리|카나리아"` 와 등록부 항목. ⚠️ 고쳐져 더 안 새면 **여기서 지워야 통과한다**(낡은 항목 검사).
     *
     * 비었다 — 전송 오류 뿌리 넷(introspect·logout 의 Guzzle 프레임 인자)은 SDK 가 하위 예외 원본 대신
     * `SanitizedCause`(인자를 뺀 트레이스)를 달면서 닫혔다(`php-exception-trace-third-party-args`). 적대적 응답
     * 쪽은 `MalformedTokenResponseTest` 가 잰다.
     *
     * @var array<string, string>
     */
    private const KNOWN_LEAKS = [];

    /** @return array<string, string> 비어 있어도 표다 — 상수의 리터럴 타입(`array{}`)으로 읽으면 조회가 「항상 거짓」이 된다. */
    private static function knownLeaks(): array
    {
        return self::KNOWN_LEAKS;
    }

    /**
     * 비밀 이름인데 닿은 인스턴스가 전부 빈 값이어도 되는 프로퍼티 — `"<클래스>.<프로퍼티>"` => 이유. ⚠️ 이유 없는 면제는 넣지
     * 않는다. 더는 「닿고 · 빈 값만」이 아니면(비지 않은 값이 보였거나 닿지 않으면) 낡은 면제다.
     *
     * @var array<string, string>
     */
    private const EMPTY_SECRET_EXEMPT = [
        \Xzawed\Keycloak\Internal\AdminTokenStorage::class . '.accessToken' => 'fschmtt 의 admin 토큰 부여만 채운다 — 뿌리는 admin 요청을 '
            . '내지 않는다(네트워크 없음). 채운 저장소의 덤프가 토큰을 찍지 않음은 '
            . 'AdminUnauthorizedInvalidationTest::testTheTokenStorageDumpPrintsNoToken 이 잰다.',
        \Xzawed\Keycloak\Internal\AdminTokenStorage::class . '.refreshToken' => 'accessToken 과 같은 이유(client_credentials 부여는 대개 '
            . 'refresh token 을 주지 않는다).',
        \Xzawed\Keycloak\KeycloakConfig::class . '.tlsClientKey' => '경로이지 비밀이 아니다 — 키 바이트는 SDK 가 읽지 않고 curl 이 '
            . '연결 때 그 파일에서 읽는다. 뿌리는 TLS 를 설정하지 않아 늘 null 로 닿는다(설정한 경로는 MtlsTest 가 잰다).',
    ];

    /** @return array<string, string> `knownLeaks()` 와 같은 이유로 접근자를 거친다. */
    private static function emptySecretExempt(): array
    {
        return self::EMPTY_SECRET_EXEMPT;
    }

    /** 규칙 1 — 이 낱말 하나라도 있으면 비밀 이름이다(낱말 전체로만 — `keycloak` 은 `key` 가 아니다). */
    private const SECRET_WORDS = ['secret', 'password', 'passwd', 'passphrase', 'token', 'credential', 'verifier', 'private', 'key', 'bearer'];

    /**
     * 필드 이름의 낱말 — `_`·`-`·`$`·`.`·`@`·`#` 와 대소문자 경계(대문자 묶음은 다음 대문자 낱말 앞에서 끝난다: `IDToken` →
     * `ID`·`Token`)로 자르고, 소문자로 바꿔 끝의 `s` 하나를 뗀다.
     *
     * @return list<string>
     */
    private static function words(string $name): array
    {
        $words = [];
        $parts = preg_split('/[_\-$.@#]+/', $name);
        foreach ($parts === false ? [] : $parts as $part) {
            preg_match_all('/[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+/', $part, $m);
            foreach ($m[0] as $w) {
                $w = strtolower($w);
                $words[] = str_ends_with($w, 's') ? substr($w, 0, -1) : $w;
            }
        }

        return $words;
    }

    private static function secretNamed(string $name): bool
    {
        return array_intersect(self::words($name), self::SECRET_WORDS) !== [];
    }

    /** 규칙 3 — null, 빈 문자열, 빈 배열. 불리언·숫자·열거형·그 밖의 객체는 비지 않았다. */
    private static function emptyValue(mixed $v): bool
    {
        return $v === null || $v === '' || $v === [];
    }

    /**
     * SDK 클래스가 선언한 프로퍼티마다 이 인스턴스가 비지 않은 값을 쥐었는가 — 판정은 테스트가 한다. 규칙 2: 선언한 클래스가 이
     * SDK(`Xzawed\Keycloak\`)의 것인 프로퍼티만 센다(`\Exception` 의 message·trace 따위는 빼고). 초기화되지 않은 타입
     * 프로퍼티는 빈 값이다.
     */
    private static function record(object $o): void
    {
        for ($c = new \ReflectionClass($o); $c !== false; $c = $c->getParentClass()) {
            if (!str_starts_with($c->getName(), 'Xzawed\\Keycloak\\')) {
                continue;
            }
            foreach ($c->getProperties() as $p) {
                if ($p->isStatic() || $p->getDeclaringClass()->getName() !== $c->getName()) {
                    continue;
                }
                $key = $c->getName() . '.' . $p->getName();
                $nonEmpty = $p->isInitialized($o) && !self::emptyValue($p->getValue($o));
                self::$fields[$key] = (self::$fields[$key] ?? false) || $nonEmpty;
            }
        }
    }

    /** @return list<string> 비밀 이름인데 닿은 인스턴스가 전부 빈 값을 쥔 프로퍼티, 그리고 낡은 면제(규칙 4·5). */
    private static function emptySecretProblems(): array
    {
        $problems = [];
        foreach (self::$fields as $key => $seen) {
            $prop = substr($key, (int) strrpos($key, '.') + 1);
            if (!$seen && self::secretNamed($prop) && !array_key_exists($key, self::emptySecretExempt())) {
                $problems[] = "$key: secret-named but every reached instance holds an empty value — fill it from a root with a canary, or exempt it with a reason";
            }
        }
        foreach (array_keys(self::emptySecretExempt()) as $key) {
            if ((self::$fields[$key] ?? true) === true) {
                $problems[] = "$key: EMPTY_SECRET_EXEMPT 에 있지만 더는 「닿고 · 빈 값만」이 아니다(비지 않은 값이 보였거나 닿지 않는다) — 낡은 면제다";
            }
        }
        sort($problems);

        return $problems;
    }

    /** @var array<string, true> */
    private static array $knownSeen = [];

    // ⚠️ 하네스 상태는 **정적**으로 둔다 — 예외의 트레이스 인자에 PHPUnit 러너 프레임이 테스트 객체를 싣고,
    // `var_dump` 가 그 인스턴스 프로퍼티를 찍는다. 인스턴스에 카나리아를 두면 SDK 와 무관한 누출이 잡힌다
    // (실측: 예외 뿌리 전부가 카나리아 여덟을 다 찍었다). 정적 프로퍼티는 덤프에 안 나온다.
    /** @var array<string, string> 이름 => 값 */
    private static array $canaries = [];
    /** @var array<string, true> */
    private static array $visited = [];
    /** @var list<string> */
    private static array $leaks = [];
    /** @var array<string, bool> `"<선언 클래스>.<프로퍼티>"` => 닿은 인스턴스 하나라도 비지 않은 값을 쥐었는가(`record`) */
    private static array $fields = [];

    protected function setUp(): void
    {
        ini_set('zend.exception_ignore_args', '0');
        self::$canaries = [];
        self::$knownSeen = [];
        self::$visited = [];
        self::$leaks = [];
        self::$fields = [];
    }

    /** @return array{priv:string,jwk:array<string,mixed>} */
    private static function rsaKey(): array
    {
        $res = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($res);
        self::assertTrue(openssl_pkey_export($res, $priv));
        self::assertIsString($priv);
        $details = openssl_pkey_get_details($res);
        self::assertIsArray($details);
        $rsa = $details['rsa'];
        self::assertIsArray($rsa);
        self::assertIsString($rsa['n']);
        self::assertIsString($rsa['e']);
        $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');

        return ['priv' => $priv, 'jwk' => [
            'kty' => 'RSA', 'kid' => 'k1', 'use' => 'sig', 'alg' => 'RS256',
            'n' => $b64($rsa['n']), 'e' => $b64($rsa['e']),
        ]];
    }

    /**
     * 가짜 IdP — 경로로 응답을 고른다(순서 큐가 아니라서 호출 순서가 바뀌어도 안 깨진다).
     *
     * @param array<string, mixed> $jwk
     */
    private static function idp(array $jwk): GuzzleClient
    {
        $json = ['Content-Type' => 'application/json'];
        $handler = static function (RequestInterface $req) use ($json, $jwk): PromiseInterface {
            $path = $req->getUri()->getPath();
            return Create::promiseFor(match (true) {
                str_ends_with($path, '/realms/bad/protocol/openid-connect/token') => new Response(401, $json, '{"error":"invalid_client"}'),
                str_ends_with($path, '/token/introspect') => new Response(200, $json, '{"active":true,"username":"svc","client_id":"c","sub":"u1"}'),
                str_ends_with($path, '/token') => new Response(200, $json, json_encode([
                    'access_token' => self::ACCESS, 'token_type' => 'Bearer', 'expires_in' => 300,
                    'refresh_token' => self::REFRESH, 'id_token' => self::ID,
                ], JSON_THROW_ON_ERROR)),
                str_ends_with($path, '/certs') => new Response(200, $json, json_encode(['keys' => [$jwk]], JSON_THROW_ON_ERROR)),
                default => new Response(404),
            });
        };

        return new GuzzleClient(['handler' => HandlerStack::create($handler), 'http_errors' => true]);
    }

    private static function authClient(KeycloakConfig $cfg, GuzzleClient $http): AuthClient
    {
        $ep = new OidcEndpoints($cfg);

        return new AuthClient($cfg, $ep, new JwtValidator($cfg, $ep, new JwksStore($ep->jwks(), $http, new HttpFactory())), $http);
    }

    /** @return \Throwable */
    private static function caught(callable $fn): \Throwable
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            return $e;
        }
        self::fail('실패 뿌리를 못 만들었다 — 가짜 IdP 가 실패를 안 냈다');
    }

    /**
     * 공개 API 로 뿌리를 만들고, 그 과정이 흘려 넣은 비밀 전부를 카나리아로 남긴다.
     * `HostilePathMatrixTest` 가 같은 뿌리에서 선언 집합을 파생한다 — 뿌리를 더하면 행렬도 따라 넓어진다.
     *
     * @return array<string, object>
     */
    public static function roots(): array
    {
        $key = self::rsaKey();
        $http = self::idp($key['jwk']);
        $cfg = new KeycloakConfig(self::SERVER, 'r', 'c', self::SECRET);

        $kc = KeycloakClient::create($cfg);
        $admin = $kc->admin();
        $ar = $kc->auth()->createAuthorizationRequest('https://app/cb');

        $auth = self::authClient($cfg, $http);
        $ts = $auth->clientCredentialsToken();
        $ir = $auth->introspect(self::ACCESS);
        // 액세스 토큰 — typ 는 Keycloak 이 쓰는 `Bearer` 다(validate() 는 Bearer · DPoP 만 받는다).
        $jwt = FbJwt::encode([
            'iss' => self::SERVER . '/realms/r', 'sub' => 'u1', 'aud' => 'c', 'typ' => 'Bearer',
            'exp' => time() + 60, 'iat' => time(),
        ], $key['priv'], 'RS256', 'k1');
        $vt = $auth->validate($jwt);

        $provider = new ClientCredentialsTokenProvider($cfg, new OidcEndpoints($cfg), $http, new HttpFactory(), new HttpFactory());
        $provider->getToken();

        // ⚠️ 카나리아가 실제로 흘러 들어갔는가 — 안 흘렀으면 아래 누출 검사는 없는 것을 찾으며 통과한다.
        self::assertSame([self::ACCESS, self::REFRESH, self::ID], [$ts->accessToken, $ts->refreshToken, $ts->idToken]);
        self::assertNotSame('', $ar->codeVerifier);

        $adminBody = json_encode(['credentials' => [['type' => 'password', 'value' => self::PASSWORD]]], JSON_THROW_ON_ERROR);
        $adminReq = new Request('POST', self::SERVER . '/admin/realms/r/users', [], $adminBody);
        $down = self::authClient($cfg, new GuzzleClient(['handler' => HandlerStack::create(
            static fn (RequestInterface $r): PromiseInterface => Create::rejectionFor(new ConnectException('refused', $r)),
        )]));

        // private_key_jwt 설정 — `ClientAuthentication` 의 키와 `Internal\ClientAssertionKey` 가 걷기에 닿는 자리. 카나리아는 PEM 본문 한 줄.
        $pkjwtPem = str_replace('TESTING KEY', 'PRIVATE KEY', (string) file_get_contents(__DIR__ . '/Fixtures/pkjwt/rsa2048.pem'));
        $pkjwtLine = explode("\n", $pkjwtPem)[2];
        self::assertGreaterThanOrEqual(32, \strlen($pkjwtLine));
        $pkjwt = KeycloakClient::create(new KeycloakConfig(self::SERVER, 'r', 'c', clientAuthentication: ClientAuthentication::privateKeyJwt($pkjwtPem, 'PS256', 'dump-kid')));

        self::$canaries = [
            'PKJWT_PEM' => $pkjwtLine,
            'SECRET' => self::SECRET, 'ACCESS' => self::ACCESS, 'REFRESH' => self::REFRESH, 'ID' => self::ID,
            'GARBAGE' => self::GARBAGE, 'PASSWORD' => self::PASSWORD, 'VERIFIER' => $ar->codeVerifier, 'JWT' => $jwt,
            // introspect 의 Basic 헤더 값 — 시크릿의 인코딩된 형태도 비밀이다.
            'BASIC' => base64_encode(rawurlencode('c') . ':' . rawurlencode(self::SECRET)),
        ];

        return [
            'KeycloakClient::create' => $kc,
            'admin()' => $admin,
            'users()' => $admin->users(), 'clients()' => $admin->clients(), 'realms()' => $admin->realms(),
            'roles()' => $admin->roles(), 'groups()' => $admin->groups(),
            'createAuthorizationRequest' => $ar,
            'AuthClient' => $auth, 'clientCredentialsToken' => $ts, 'introspect' => $ir, 'validate' => $vt,
            'ClientCredentialsTokenProvider' => $provider,
            // tls_client_auth 설정(시크릿 없음) — `ClientAuthentication` 이 걷기에 닿는 자리.
            'KeycloakClient::create (tls_client_auth)' => KeycloakClient::create(new KeycloakConfig(self::SERVER, 'r', 'c', clientAuthentication: ClientAuthentication::tlsClientAuth())),
            'KeycloakClient::create (private_key_jwt)' => $pkjwt,
            // ⚠️ 클로저가 PEM 을 쥐지 않게 한다(`use`·화살표 함수의 포획) — `caught()` 프레임 인자인 클로저를 덤프가 포획 변수째 찍는다.
            'private_key_jwt config error' => self::caught(static fn () => ClientAuthentication::privateKeyJwt(self::pkcs1Pem())),
            'auth error' => self::caught(static fn () => self::authClient(new KeycloakConfig(self::SERVER, 'bad', 'c', self::SECRET), $http)->clientCredentialsToken()),
            'validation error' => self::caught(static fn () => $auth->validate(self::GARBAGE)),
            'introspect transport error' => self::caught(static fn () => $down->introspect(self::ACCESS)),
            'logout transport error' => self::caught(static fn () => $down->logout(self::REFRESH)),
            'config error' => self::caught(static fn () => new KeycloakConfig('', 'r', 'c', self::SECRET)),
            'admin 404' => self::caught(static fn () => ErrorTranslation::call(static fn () => throw new ClientException('HTTP 404', $adminReq, new Response(404)))),
            'admin 409' => self::caught(static fn () => ErrorTranslation::call(static fn () => throw new ClientException('HTTP 409', $adminReq, new Response(409)))),
            'admin 403' => self::caught(static fn () => ErrorTranslation::call(static fn () => throw new ClientException('HTTP 403', $adminReq, new Response(403)))),
            'admin 500' => self::caught(static fn () => ErrorTranslation::call(static fn () => throw new ServerException('HTTP 500', $adminReq, new Response(500)))),
        ];
    }

    /** The private_key_jwt fixture relabelled PKCS#1 — refused at rule 2 (its error must not carry the PEM). */
    private static function pkcs1Pem(): string
    {
        $pem = str_replace('TESTING KEY', 'RSA PRIVATE KEY', (string) file_get_contents(__DIR__ . '/Fixtures/pkjwt/rsa2048.pem'));

        return $pem;
    }

    private static function isOwn(object $o): bool
    {
        return str_starts_with($o::class, 'Xzawed\\Keycloak\\');
    }

    /**
     * 걷기 — 뿌리에서 리플렉션으로 닿는 이 SDK 의 객체마다 `$visit(객체, 경로)` 를 부른다(방문 뒤 그 프로퍼티로 내려간다).
     * ⚠️ `HostilePathMatrixTest` 가 **이 걷기**로 선언 집합과 수신자를 얻는다 — 두 번째 걷기를 만들지 않는다.
     *
     * @param \SplObjectStorage<object, mixed> $seen
     * @param \Closure(object, string): void $visit
     */
    public static function reach(mixed $v, string $path, \SplObjectStorage $seen, \Closure $visit): void
    {
        if (is_array($v)) {
            foreach ($v as $k => $x) {
                self::reach($x, $path . '[' . $k . ']', $seen, $visit);
            }
            return;
        }
        if (!is_object($v) || $seen->contains($v)) {
            return;
        }
        $seen->attach($v);
        if (!self::isOwn($v)) {
            return;
        }
        $visit($v, $path);
        // 부모의 private 까지 — ReflectionObject 는 자기 클래스의 private 만 준다.
        for ($c = new \ReflectionClass($v); $c !== false; $c = $c->getParentClass()) {
            foreach ($c->getProperties() as $p) {
                if ($p->isStatic() || $p->getDeclaringClass()->getName() !== $c->getName() || !$p->isInitialized($v)) {
                    continue;
                }
                self::reach($p->getValue($v), $path . '->' . $p->getName(), $seen, $visit);
            }
        }
    }

    /** @param \SplObjectStorage<object, mixed> $seen */
    private static function walk(mixed $v, string $path, \SplObjectStorage $seen): void
    {
        // ⚠️ 기록은 이 방문 함수에서 한다 — `reach()` 는 적대 경로 행렬과 함께 쓰므로 그대로 둔다(행렬의 동작·출력은 그대로다).
        self::reach($v, $path, $seen, static function (object $o, string $p): void {
            for ($c = new \ReflectionClass($o); $c !== false; $c = $c->getParentClass()) {
                self::$visited[$c->getName()] = true;
            }
            self::record($o);
            self::render($o, $p);
        });
    }

    private static function render(object $o, string $path): void
    {
        $outs = [];
        ob_start();
        var_dump($o);
        $outs['var_dump'] = (string) ob_get_clean();
        $outs['print_r'] = print_r($o, true);
        if ($o instanceof \Stringable) {
            $outs['(string)'] = (string) $o;
        }
        if ($o instanceof \JsonSerializable) {
            $outs['json_encode'] = (string) json_encode($o);
        }
        foreach ($outs as $how => $out) {
            foreach (self::$canaries as $name => $c) {
                if (str_contains($out, $c)) {
                    $key = strtok($path, '-[') . '|' . $name;
                    if (array_key_exists($key, self::knownLeaks())) {
                        self::$knownSeen[$key] = true;
                        continue;
                    }
                    self::$leaks[] = sprintf('%s [%s] %s: 비밀 %s 가 원문으로 찍혔다', $path, $o::class, $how, $name);
                }
            }
        }
    }

    /** @return list<class-string> `php/src` 의 클래스 선언 전수 — 손 목록이 아니라 트리에서 파생한다. */
    private static function declaredClasses(): array
    {
        $found = [];
        /** @var \SplFileInfo $file */
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(\dirname(__DIR__, 2) . '/src')) as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $src = (string) file_get_contents($file->getPathname());
            if (
                preg_match('/^namespace\s+([^;]+);/m', $src, $ns) === 1
                && preg_match('/^(?:final\s+|abstract\s+|readonly\s+)*class\s+(\w+)/m', $src, $cls) === 1
            ) {
                $fqcn = trim($ns[1]) . '\\' . $cls[1];
                if (class_exists($fqcn)) {
                    $found[] = $fqcn;
                }
            }
        }
        sort($found);

        return $found;
    }

    public function testReachableObjectsDoNotDumpSecrets(): void
    {
        $roots = self::roots();
        $seen = new \SplObjectStorage();
        foreach ($roots as $name => $obj) {
            self::walk($obj, $name, $seen);
        }
        self::assertSame([], self::$leaks, "기본 표현이 비밀을 찍는다:\n" . implode("\n", self::$leaks));
        self::assertSame(
            [],
            array_keys(array_diff_key(self::knownLeaks(), self::$knownSeen)),
            '알려진 누출이 더 안 난다 — 고쳐졌으면 KNOWN_LEAKS 와 등록부 항목을 함께 닫아라',
        );

        $declared = self::declaredClasses();
        self::assertGreaterThanOrEqual(20, count($declared), 'php/src 반사가 클래스를 거의 못 찾았다 — 파생이 공허하다');
        $problems = [];
        foreach ($declared as $class) {
            $stateless = (new \ReflectionClass($class))->getProperties() === []
                || array_filter((new \ReflectionClass($class))->getProperties(), static fn (\ReflectionProperty $p): bool => !$p->isStatic()) === [];
            $reached = isset(self::$visited[$class]);
            $exempt = array_key_exists($class, self::EXEMPT);
            if ($reached && $exempt) {
                $problems[] = "$class: 걷기에 닿는데 면제 표에도 있다 — 면제를 지워라";
            } elseif (!$reached && !$exempt && !$stateless) {
                $problems[] = "$class: 공개 API 뿌리에서 닿지 않는 상태 있는 클래스다 — 만드는 경로를 뿌리에 더하거나, 이유와 함께 면제하라";
            }
        }
        foreach (array_keys(self::EXEMPT) as $class) {
            if (!in_array($class, $declared, true)) {
                $problems[] = "$class: 면제 표에 있지만 선언이 없다 — 낡은 면제다";
            }
        }
        self::assertSame([], $problems, implode("\n", $problems));

        $named = array_filter(array_keys(self::$fields), static fn (string $key): bool => self::secretNamed(substr($key, (int) strrpos($key, '.') + 1)));
        self::assertGreaterThanOrEqual(5, count($named), '비밀 이름의 프로퍼티를 거의 못 봤다 — 기록이 공허하다');
        $empty = self::emptySecretProblems();
        self::assertSame([], $empty, implode("\n", $empty));
    }

    /** 규칙 1 의 낱말 자르기 — 약어 묶음은 다음 대문자 낱말 앞에서 끝나고, 낱말 전체로만 대조한다. */
    public function testSecretNameWordSplitting(): void
    {
        self::assertSame(['id', 'token'], self::words('IDToken'));
        self::assertSame(['client', 'secret'], self::words('clientSecret'));
        self::assertSame(['jwk', 'key'], self::words('jwksKeys'));   // 끝의 s 하나를 뗀다
        self::assertTrue(self::secretNamed('codeVerifier'));
        self::assertFalse(self::secretNamed('keycloak'));   // `key` 가 아니다
        self::assertFalse(self::secretNamed('expectedAudience'));
    }
}
