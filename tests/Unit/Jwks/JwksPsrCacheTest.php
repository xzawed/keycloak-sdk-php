<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Jwks;

use GuzzleHttp\Psr7\{HttpFactory, Response};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface, ResponseInterface};
use Psr\SimpleCache\CacheInterface;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\Exception\TokenValidationError;
use Xzawed\Keycloak\Jwks\JwksStore;
use Xzawed\Keycloak\{KeycloakClient, KeycloakConfig};

/**
 * PSR-16 JWKS 공유 훅(registry `php-no-psr-cache-hook`) — PHP-FPM 은 요청마다 새 프로세스라 `JwksStore` 의 메모리
 * 캐시가 요청을 넘지 못하고 첫 검증마다 JWKS 를 다시 받았다. 소비자가 주는 PSR-16 캐시에 **받은 그대로의 JWKS
 * 문서와 받은 벽시계 시각**(`{"at":…,"doc":…}`)을 두고, 다음 스토어는 그 문서를 네트워크와 **같은** 파싱·검증
 * 경로로 읽는다. ⚠️ 키 집합은 어느 프로세스가 받았든 IdP 에서 받은 뒤 300 초를 넘겨 쓰이지 않는다(아홉 언어 공통 수명).
 */
final class JwksPsrCacheTest extends TestCase
{
    private const URI = 'http://kc/realms/r/protocol/openid-connect/certs';

    /** 시험의 벽시계 기준(유닉스 초) — 스토어마다 리플렉션으로 끼운다. */
    private const T = 1_800_000_000;

    private static function doc(string ...$kids): string
    {
        return json_encode(['keys' => array_map(static fn (string $k): array => ['kid' => $k, 'kty' => 'RSA', 'n' => 'x', 'e' => 'AQAB'], $kids)], JSON_THROW_ON_ERROR);
    }

    /** 캐시 항목 — 받은 시각 `at` 과 받은 그대로의 문서 `doc`. */
    private static function entry(string $doc, int $at = self::T): string
    {
        return json_encode(['at' => $at, 'doc' => $doc], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /** @return array<mixed> 캐시 항목을 풀어 본다 */
    private static function decoded(mixed $entry): array
    {
        self::assertIsString($entry);
        $d = json_decode($entry, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($d);

        return $d;
    }

    /** @param list<ResponseInterface> $responses 차례대로 돌려줄 응답 — 다 쓰면 시험이 실패한다 */
    private static function http(array $responses): CountingHttp
    {
        return new CountingHttp($responses);
    }

    /** 벽시계(`wallClock`)와 단조 시계(`clock`)를 `$clocks` 로 바꿔 끼운다 — sleep 없이 수명을 넘긴다. */
    private static function store(ClientInterface $http, ?CacheInterface $cache, int $minRefetch = 30, ?Clocks $clocks = null): JwksStore
    {
        $clocks ??= new Clocks();
        $store = new JwksStore(self::URI, $http, new HttpFactory(), $minRefetch, cache: $cache);
        (new \ReflectionProperty($store, 'wallClock'))->setValue($store, static fn (): int => $clocks->wall);
        (new \ReflectionProperty($store, 'clock'))->setValue($store, static fn (): float => $clocks->mono);

        return $store;
    }

    private static function key(): string
    {
        return self::cacheKeyOf(self::store(self::http([]), new ArrayCache()));
    }

    private static function cacheKeyOf(JwksStore $store): string
    {
        $m = new \ReflectionMethod($store, 'cacheKey');
        $k = $m->invoke($store);
        self::assertIsString($k);

        return $k;
    }

    public function testJwksPsrCacheHitServesASecondStoreWithoutAnyHttpRequest(): void
    {
        $cache = new ArrayCache();
        $body = self::doc('k1');
        $first = self::http([new Response(200, [], $body)]);
        self::assertSame('k1', self::store($first, $cache)->getKeyByKid('k1')['kid']);
        self::assertSame(1, $first->calls);
        // 받은 그대로의 문서가 받은 시각과 함께, 키 집합 수명(300 초)을 TTL 로 들어갔다
        self::assertSame([self::key()], array_keys($cache->data));
        self::assertSame(['at' => self::T, 'doc' => $body], self::decoded($cache->data[self::key()]));
        self::assertSame([300], $cache->ttls);

        // 다음 FPM 요청 = 새 스토어 — 같은 캐시만 나눈다
        $second = self::http([]);
        self::assertSame('k1', self::store($second, $cache)->getKeyByKid('k1')['kid']);
        $third = self::http([]);
        self::assertSame('k1', self::store($third, $cache)->getKeyByKid('k1')['kid']);
        self::assertSame(0, $second->calls + $third->calls);
    }

    public function testJwksPsrCacheUnknownKidInTheCachedDocumentFetchesThenUpdatesTheCache(): void
    {
        $cache = new ArrayCache();
        $cache->data[self::key()] = self::entry(self::doc('k1'), self::T - 100);
        $rotated = self::doc('k1', 'k2');
        $http = self::http([new Response(200, [], $rotated)]);

        self::assertSame('k2', self::store($http, $cache)->getKeyByKid('k2')['kid']);
        self::assertSame(1, $http->calls);
        self::assertSame(['at' => self::T, 'doc' => $rotated], self::decoded($cache->data[self::key()]));
    }

    public function testJwksPsrCacheRotationAnotherStoreAlreadyFetchedResolvesWithoutHttp(): void
    {
        $cache = new ArrayCache();
        $a = self::store($httpA = self::http([new Response(200, [], self::doc('k1'))]), $cache);
        self::assertSame('k1', $a->getKeyByKid('k1')['kid']);
        // 다른 워커가 회전 뒤의 문서를 받아 캐시에 썼다
        $cache->data[self::key()] = self::entry(self::doc('k1', 'k2'));

        self::assertSame('k2', $a->getKeyByKid('k2')['kid']);
        self::assertSame(1, $httpA->calls);
    }

    public function testJwksPsrCacheForgedKidFloodReadsTheCacheOncePerRefetchWindow(): void
    {
        $cache = new ArrayCache();
        $store = self::store($http = self::http([new Response(200, [], self::doc('k1')), new Response(200, [], self::doc('k1'))]), $cache, 60);
        $store->getKeyByKid('k1');
        $gets = $cache->gets;
        for ($i = 0; $i < 20; $i++) {
            try {
                $store->getKeyByKid('forged-' . $i);
                self::fail('a forged kid must be refused');
            } catch (TokenValidationError) {
            }
        }
        // 창 하나에 캐시 읽기 한 번 · 네트워크 한 번 — 위조 kid 가 캐시 백엔드도 IdP 도 두드리지 못한다
        self::assertSame(1, $cache->gets - $gets);
        self::assertSame(2, $http->calls);
    }

    public function testJwksPsrCacheGetAndSetThrowingStillValidateOverTheNetwork(): void
    {
        foreach ([new ThrowingCache(new CacheArgumentError('bad key')), new ThrowingCache(new \RuntimeException('redis down'))] as $cache) {
            $http = self::http([new Response(200, [], self::doc('k1'))]);
            self::assertSame('k1', self::store($http, $cache)->getKeyByKid('k1')['kid']);
            self::assertSame(1, $http->calls);
            self::assertSame(1, $cache->gets);
            self::assertSame(1, $cache->sets);
        }
    }

    /** @return array<string, array{mixed}> */
    public static function unusableValues(): array
    {
        $doc = self::doc('k1');

        return [
            'not a string' => [['at' => self::T, 'doc' => $doc]],
            'not json' => ['{"at":'],
            'json but not an object' => ['[1]'],
            // 1차 판(래퍼 없는 문서)이 남긴 항목 — 받은 시각을 모르니 수명을 잴 수 없다
            'bare document (old format)' => [$doc],
            'at missing' => [json_encode(['doc' => $doc], JSON_THROW_ON_ERROR)],
            'at not an int' => [json_encode(['at' => (string) self::T, 'doc' => $doc], JSON_THROW_ON_ERROR)],
            'at a float' => [json_encode(['at' => self::T + 0.5, 'doc' => $doc], JSON_THROW_ON_ERROR)],
            'doc missing' => [json_encode(['at' => self::T], JSON_THROW_ON_ERROR)],
            'doc not a string' => [json_encode(['at' => self::T, 'doc' => ['keys' => [['kid' => 'k1', 'kty' => 'RSA']]]], JSON_THROW_ON_ERROR)],
            'doc not json' => [self::entry('{"keys":')],
            'doc not a key set' => [self::entry('{"nokeys":[]}')],
            'doc an empty key set' => [self::entry('{"keys":[]}')],
            'doc only a symmetric key' => [self::entry('{"keys":[{"kid":"k1","kty":"oct","k":"c2VjcmV0"}]}')],
            'doc keys without kid' => [self::entry('{"keys":[{"kty":"RSA"}]}')],
        ];
    }

    #[DataProvider('unusableValues')]
    public function testJwksPsrCacheUnusableCachedValueIsAMissAndIsOverwritten(mixed $value): void
    {
        $cache = new ArrayCache();
        $cache->data[self::key()] = $value;
        $body = self::doc('k1');
        $http = self::http([new Response(200, [], $body)]);

        $jwk = self::store($http, $cache)->getKeyByKid('k1');
        self::assertSame('RSA', $jwk['kty']);
        self::assertSame(1, $http->calls);
        self::assertSame(['at' => self::T, 'doc' => $body], self::decoded($cache->data[self::key()]));
    }

    /** @return array<string, array{string}> */
    public static function oversizedEntries(): array
    {
        // 문서가 상한 바로 위 — 그 자체로는 k1 을 푸는 올바른 JSON 이다(공백 채움)
        $big = self::doc('k1');
        $big = substr($big, 0, -1) . str_repeat(' ', JwksStore::JWKS_MAX_BYTES + 1 - strlen($big)) . '}';
        $entry = self::entry(self::doc('k1'));
        // 항목 자체가 어떤 상한 안 문서의 이스케이프 판보다도 크다 — 안의 문서는 작지만 풀기 전에 거른다
        $padded = substr($entry, 0, -1) . str_repeat(' ', 2 * JwksStore::JWKS_MAX_BYTES + 64) . '}';

        return [
            'doc over the cap' => [self::entry($big)],
            'entry over its bound' => [$padded],
        ];
    }

    #[DataProvider('oversizedEntries')]
    public function testJwksPsrCacheOversizedCachedValueIsAMiss(string $entry): void
    {
        self::assertIsArray(json_decode($entry, true), 'the oversized entry must otherwise be usable');
        $cache = new ArrayCache();
        $cache->data[self::key()] = $entry;
        $http = self::http([new Response(200, [], self::doc('k1'))]);

        self::store($http, $cache)->getKeyByKid('k1');
        self::assertSame(1, $http->calls);
    }

    public function testJwksPsrCacheEntryAged299IsUsedAndExpiresOneSecondLater(): void
    {
        $clocks = new Clocks();
        $cache = new ArrayCache();
        $cache->data[self::key()] = self::entry(self::doc('k1'), self::T - 299);
        $http = self::http([new Response(200, [], self::doc('k1'))]);
        $store = self::store($http, $cache, clocks: $clocks);

        self::assertSame('k1', $store->getKeyByKid('k1')['kid']);
        $clocks->mono = 1000.999;
        self::assertSame('k1', $store->getKeyByKid('k1')['kid']);
        self::assertSame(0, $http->calls, 'an entry 299 s old is used for its last second');

        // 1 초 뒤 — IdP 에서 받은 지 300 초다. 메모리의 집합도 캐시의 항목도 더는 쓰이지 않는다
        $clocks->mono = 1001.0;
        $clocks->wall = self::T + 1;
        self::assertSame('k1', $store->getKeyByKid('k1')['kid']);
        self::assertSame(1, $http->calls);
        self::assertSame(['at' => self::T + 1, 'doc' => self::doc('k1')], self::decoded($cache->data[self::key()]));
    }

    /** @return array<string, array{int}> */
    public static function entryAgesOutsideTheLifetime(): array
    {
        return [
            'aged 300 s' => [300],
            'aged 301 s' => [301],
            'from the future (1 s)' => [-1],
        ];
    }

    #[DataProvider('entryAgesOutsideTheLifetime')]
    public function testJwksPsrCacheEntryAtOrPastTheLifetimeOrFromTheFutureIsAMiss(int $age): void
    {
        $cache = new ArrayCache();
        $cache->data[self::key()] = self::entry(self::doc('k1'), self::T - $age);
        $http = self::http([new Response(200, [], self::doc('k1'))]);

        self::assertSame('k1', self::store($http, $cache)->getKeyByKid('k1')['kid']);
        self::assertSame(1, $http->calls);
    }

    /** @return array<string, array{ResponseInterface}> */
    public static function failedFetches(): array
    {
        return [
            'HTTP 503' => [new Response(503, [], self::doc('k1'))],
            'empty key set' => [new Response(200, [], '{"keys":[]}')],
            'oversized body' => [new Response(200, [], str_repeat(' ', JwksStore::JWKS_MAX_BYTES + 1))],
        ];
    }

    #[DataProvider('failedFetches')]
    public function testJwksPsrCacheIsNotWrittenWhenTheFetchFails(ResponseInterface $response): void
    {
        $cache = new ArrayCache();
        try {
            self::store(self::http([$response]), $cache)->getKeyByKid('k1');
            self::fail('the fetch must fail');
        } catch (KeycloakTransportError) {
        }
        self::assertSame(0, $cache->sets);
        self::assertSame([], $cache->data);
    }

    public function testJwksPsrCacheKeyIsPortableAcrossPsr16Implementations(): void
    {
        // PSR-16 §1.2.1: 구현이 반드시 받아야 하는 키는 `A-Z a-z 0-9 _ .` 로 64 자까지다
        $k = self::key();
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_.]{1,64}\z/', $k);
        self::assertStringStartsWith('kcsdk.jwks.', $k);
        self::assertSame(substr(hash('sha256', self::URI), 0, 64 - strlen('kcsdk.jwks.')), substr($k, strlen('kcsdk.jwks.')));
        $other = self::cacheKeyOf(new JwksStore(self::URI . 'x', self::http([]), new HttpFactory(), cache: new ArrayCache()));
        self::assertNotSame($k, $other);
    }

    public function testJwksPsrCacheWithoutACacheBehavesAsBefore(): void
    {
        $http = self::http([new Response(200, [], self::doc('k1')), new Response(200, [], self::doc('k1'))]);
        self::store($http, null)->getKeyByKid('k1');
        self::store($http, null)->getKeyByKid('k1');
        self::assertSame(2, $http->calls);
    }

    public function testJwksPsrCacheReachesTheStoreThroughKeycloakClientCreate(): void
    {
        $cache = new ArrayCache();
        $client = KeycloakClient::create(new KeycloakConfig(serverUrl: 'http://kc:8080', realm: 'r', clientId: 'c'), $cache);
        $validator = (new \ReflectionProperty($client->auth(), 'validator'))->getValue($client->auth());
        self::assertIsObject($validator);
        $store = (new \ReflectionProperty($validator, 'jwks'))->getValue($validator);
        self::assertInstanceOf(JwksStore::class, $store);
        self::assertSame($cache, (new \ReflectionProperty($store, 'cache'))->getValue($store));
    }
}

/** 시험이 움직이는 두 시계 — 벽시계(유닉스 초, 캐시 항목의 나이)와 단조 시계(초, 이 프로세스의 수명). */
final class Clocks
{
    public int $wall = 1_800_000_000;
    public float $mono = 1000.0;
}

final class CountingHttp implements ClientInterface
{
    public int $calls = 0;

    /** @param list<ResponseInterface> $responses */
    public function __construct(private array $responses) {}

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->calls++;
        $r = array_shift($this->responses);
        if ($r === null) {
            throw new \LogicException('unexpected JWKS request');
        }

        return $r;
    }
}

/** 시험용 PSR-16 — get/set 만 SDK 가 부른다. 나머지는 인터페이스를 채운다. */
final class ArrayCache implements CacheInterface
{
    /** @var array<string, mixed> */
    public array $data = [];
    /** @var list<\DateInterval|int|null> */
    public array $ttls = [];
    public int $gets = 0;
    public int $sets = 0;

    public function get(string $key, mixed $default = null): mixed
    {
        $this->gets++;

        return $this->data[$key] ?? $default;
    }

    public function set(string $key, mixed $value, \DateInterval|int|null $ttl = null): bool
    {
        $this->sets++;
        $this->data[$key] = $value;
        $this->ttls[] = $ttl;

        return true;
    }

    public function delete(string $key): bool
    {
        unset($this->data[$key]);

        return true;
    }

    public function clear(): bool
    {
        $this->data = [];

        return true;
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        throw new \LogicException('the SDK calls get and set only');
    }

    /** @param iterable<mixed, mixed> $values */
    public function setMultiple(iterable $values, \DateInterval|int|null $ttl = null): bool
    {
        throw new \LogicException('the SDK calls get and set only');
    }

    public function deleteMultiple(iterable $keys): bool
    {
        throw new \LogicException('the SDK calls get and set only');
    }

    public function has(string $key): bool
    {
        return array_key_exists($key, $this->data);
    }
}

final class CacheArgumentError extends \InvalidArgumentException implements \Psr\SimpleCache\InvalidArgumentException {}

/** 백엔드가 죽은 캐시 — get·set 이 모두 던진다. */
final class ThrowingCache implements CacheInterface
{
    public int $gets = 0;
    public int $sets = 0;

    public function __construct(private readonly \Throwable $e) {}

    public function get(string $key, mixed $default = null): mixed
    {
        $this->gets++;

        throw $this->e;
    }

    public function set(string $key, mixed $value, \DateInterval|int|null $ttl = null): bool
    {
        $this->sets++;

        throw $this->e;
    }

    public function delete(string $key): bool
    {
        throw $this->e;
    }

    public function clear(): bool
    {
        throw $this->e;
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        throw $this->e;
    }

    /** @param iterable<mixed, mixed> $values */
    public function setMultiple(iterable $values, \DateInterval|int|null $ttl = null): bool
    {
        throw $this->e;
    }

    public function deleteMultiple(iterable $keys): bool
    {
        throw $this->e;
    }

    public function has(string $key): bool
    {
        throw $this->e;
    }
}
