<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Jwks;

use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamInterface;
use Psr\SimpleCache\CacheInterface;
use Xzawed\Keycloak\Exception\KeycloakTransportError;
use Xzawed\Keycloak\Exception\SanitizedCause;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\Exception\TokenValidationError;

/**
 * DoS-safe JWKS store: caches by kid; within the lifetime (300 seconds) it refetches only for an unresolved kid, and the
 * refetch is rate-limited.
 * Blocks the unauthenticated DoS amplification in which forged-signature (wrong kid) spam hits the IdP.
 * An optional PSR-16 cache shares the JWKS document across processes (PHP-FPM) — see the constructor's `$cache`.
 */
final class JwksStore
{
    /**
     * 성공한 적재로 얻은 키 집합의 수명(초) — 그 적재가 **끝난** 때부터 단조 시계로 잰다. 다 지나면 캐시는 콜드와 같다: 다음
     * 조회가 같은 실패 백오프로 다시 받고, 실패하면 그 오류로 끝난다. ⚠️ 낡은 집합으로 돌아가지 않는다 — IdP 장애 중에도(닿지
     * 않는 JWKS 와 거둔 키를 SDK 는 가를 수 없다). 성공한 강제 재조회도 수명을 다시 시작한다. 아홉 언어 공통.
     */
    private const JWKS_MAX_AGE_SECONDS = 300;

    /**
     * Byte cap on the JWKS response body. 51200 is Nimbus's `RemoteJWKSet.DEFAULT_HTTP_SIZE_LIMIT`, and
     * go (`jwksMaxBytes`) · rust (`JWKS_MAX_BYTES`) · ruby · java · kotlin use the same number.
     *
     * ⚠️ There used to be no cap, and on top of that the body was slurped whole with `(string) $response->getBody()`
     * **before the status check** — even a huge 500 body from a compromised IdP went into memory as is.
     */
    public const JWKS_MAX_BYTES = 51200;

    /**
     * The most bytes requested from the stream at once. ⚠️ Judging by `Content-Length` alone misses a response whose header
     * is missing or false — the read stops the moment the running total, received chunk by chunk, exceeds the cap
     * (`readCapped()`).
     */
    public const JWKS_READ_CHUNK_BYTES = 8192;

    /** Prefix of the PSR-16 key; the rest is the JWKS URI's SHA-256 hex, cut so the key stays within PSR-16's 64 characters. */
    private const CACHE_KEY_PREFIX = 'kcsdk.jwks.';

    /**
     * 공유 캐시 항목(`{"at":…,"doc":…}`)을 풀기 **전의** 바이트 상한. 상한 안 문서는 JSON 문자열로 이스케이프돼도 두 배를
     * 넘지 않고(`parse()` 를 지난 문서라 UTF-8 이고 날 제어 문자는 공백 셋뿐이다), 감싸는 부분은 64 바이트 안이다.
     */
    private const CACHE_ENTRY_MAX_BYTES = 2 * self::JWKS_MAX_BYTES + 64;

    /** @var array<string,array<string,mixed>> kid → JWK */
    private array $keys = [];
    /**
     * `$keys` 의 만료 단조 시각(초). 이 프로세스가 받았으면 적재가 끝난 때 + 수명, 공유 캐시에서 왔으면 + (수명 − 항목의 나이)
     * — 어느 프로세스가 받았든 IdP 에서 받은 뒤 수명을 넘겨 쓰지 않는다. null 이면 아직 적재하지 못했다.
     */
    private ?float $expiresAt = null;
    private ?int $lastRefetchAt = null;

    /**
     * 실패한 fetch 의 백오프 — 위 30초 게이트와 **다른 축**이다(콜드 캐시 + IdP 장애).
     * 상태 기계와 그 근거는 {@see FailureBackoff} 가 소유한다.
     */
    private readonly FailureBackoff $backoff;

    /**
     * 단조 시계(초) — 키 집합의 수명과 실패 백오프가 이 시계를 읽는다. `time()` 은 1초 해상도의 벽시계라 쓰지 않는다.
     *
     * 시험 이음매다 — 시험은 리플렉션으로 바꿔 끼운다(sleep 금지). 공개 생성자에 얹지 않는 이유는 {@see FailureBackoff}
     * 머리 주석(php-semver-checker V010)이다.
     *
     * @var \Closure(): float
     */
    private \Closure $clock;

    /**
     * 벽시계(유닉스 초) — 프로세스를 넘는 값은 이것뿐이다: 공유 캐시 항목의 받은 시각 `at` 과 그 나이, 그리고 강제 재조회
     * 게이트. 단조 시계는 프로세스마다 원점이 달라 캐시에 실을 수 없다. `$clock` 과 같은 시험 이음매다.
     *
     * @var \Closure(): int
     */
    private \Closure $wallClock;

    /**
     * @param CacheInterface|null $cache Optional PSR-16 cache that shares the JWKS document (public keys only) between
     *   processes — under PHP-FPM every request is a new process, so without it the first validation of every request
     *   fetches the JWKS. Tokens are never put in it: they stay in memory. The entry carries the time the document was
     *   fetched, and a key set is never used more than 300 seconds after that, whichever process fetched it — the same
     *   lifetime as without a cache, so a key removed from the realm stops passing within 300 seconds. A cached document
     *   is parsed and filtered exactly like a fetched one (size cap, `oct` keys dropped, at least one usable key); an
     *   older or future entry, anything unusable, and any exception the cache throws, is a miss.
     *   ⚠️ The cache is your trust boundary: anyone who can write its entry can plant signing keys, and the SDK then
     *   accepts tokens signed with them. Use a cache only your application writes.
     */
    public function __construct(
        private readonly string $jwksUri,
        private readonly ClientInterface $http,
        private readonly RequestFactoryInterface $requestFactory,
        // ⚠️ 기본값을 여기 숫자로 적지 말 것 — `KeycloakConfig`가 유일한 정의 자리다. 이 클래스는
        // `final class` + public 생성자라 소비자가 파사드를 거치지 않고 직접 생성할 수 있고,
        // 예전에는 그 경로가 문서의 30이 아니라 60을 받았다(2026-08-13 Task D1).
        private readonly int $minRefetchIntervalSeconds = KeycloakConfig::DEFAULT_JWKS_MIN_REFETCH_SECONDS,
        private readonly ?CacheInterface $cache = null,
    ) {
        $this->clock = static fn (): float => (float) \hrtime(true) / 1e9;
        $this->wallClock = static fn (): int => \time();
        $this->backoff = new FailureBackoff(fn (): float => ($this->clock)());
    }

    /**
     * @return array<string,mixed> the selected JWK
     *
     * @throws TokenValidationError  kid unresolved (even after a refetch)
     * @throws KeycloakTransportError network error
     */
    public function getKeyByKid(#[\SensitiveParameter] string $kid): array
    {
        $expiresAt = $this->expiresAt;
        $cacheRead = false;
        if ($expiresAt === null || ($this->clock)() >= $expiresAt) {
            // 초기 로드와 수명이 지난 집합은 같은 콜드 적재다 — rate-limit 을 소모하지 않고(첫 키회전 허용), 실패하면 그 오류로 끝난다.
            // 공유 캐시가 먼저다 — 쓸 수 있는 항목이면 네트워크도 실패 백오프도 건드리지 않는다.
            $cacheRead = true;
            $cached = $this->readCache();
            if ($cached !== null) {
                $this->adopt($cached['keys'], $cached['age']);
            } else {
                $this->fetch();
            }
        }
        if (isset($this->keys[$kid])) {
            return $this->keys[$kid];
        }
        // 미해결 kid → 조건부 재조회(rate-limit)
        $now = ($this->wallClock)();
        if ($this->lastRefetchAt !== null && ($now - $this->lastRefetchAt) < $this->minRefetchIntervalSeconds) {
            // ⚠️ kid 는 검증 중인 토큰이 고른 값이다 — 인용하지 않는다(TokenValueEchoTest · rust/src/jwks.rs 와 같은 문구).
            throw new TokenValidationError('unknown kid (refetch rate-limited)');
        }
        // 재조회 *결정 시점*에 stamp — fetch가 실패(IdP 장애)해도 게이트가 소모되도록 한다.
        // stamp-after-fetch면 실패한 fetch가 lastRefetchAt을 갱신하지 못해, 위조 kid 스팸이
        // IdP를 무제한 때린다(미인증 DoS 증폭). Rust/Go/Python/Ruby 동형.
        $this->lastRefetchAt = $now;
        // 다른 프로세스가 회전 뒤의 문서를 이미 캐시에 썼을 수 있다 — 그 문서가 kid 를 풀면 네트워크로 가지 않는다.
        // ⚠️ 읽기는 게이트 **뒤**다 — 앞이면 위조 kid 스팸이 캐시 백엔드를 무제한 두드린다. 이 호출의 콜드 적재가 방금
        // 읽었으면 다시 읽지 않는다(같은 문서다).
        $cached = $cacheRead ? null : $this->readCache();
        if ($cached !== null && isset($cached['keys'][$kid])) {
            $this->adopt($cached['keys'], $cached['age']);

            return $cached['keys'][$kid];
        }
        $this->fetch();
        if (isset($this->keys[$kid])) {
            return $this->keys[$kid];
        }
        throw new TokenValidationError('unknown kid');
    }

    /**
     * ⚠️ 백오프 검사는 fetch **직전**이자 30초 게이트 **이후**다. 콜드 캐시에서는 `getKeyByKid`
     * 의 두 분기가 통째로 건너뛰어지므로, 이 게이트가 없으면 매 조회가 IdP 로 나간다(원래 결함).
     */
    private function fetch(): void
    {
        $remaining = $this->backoff->remaining();
        if ($remaining > 0) {
            throw new KeycloakTransportError(sprintf(
                'JWKS fetch backing off after %d consecutive failures (retry in %.2fs)',
                $this->backoff->failures(),
                $remaining,
            ));
        }
        try {
            $this->fetchOnce();
        } catch (\Throwable $e) {
            $this->backoff->recordFailure();

            throw $e;
        }
        $this->backoff->recordSuccess();
    }

    private function fetchOnce(): void
    {
        $request = $this->requestFactory->createRequest('GET', $this->jwksUri);
        try {
            $response = $this->http->sendRequest($request);
        } catch (ClientExceptionInterface $e) {
            throw new KeycloakTransportError('JWKS fetch failed', previous: SanitizedCause::of($e));
        } catch (\Throwable $e) {
            // PSR-18 밖 예외도 `validate()` 를 미분류로 빠져나가지 않는다(Grok 레그 실측: 원본이 그대로 샜다).
            throw new KeycloakTransportError('JWKS fetch failed unexpectedly', previous: SanitizedCause::of($e));
        }
        // ⚠️ 상한은 **상태와 무관하게** 건다. 200 만 겨누면 오류 응답의 거대 본문이 그대로
        // 들어온다 — 그게 수정 전의 순서였다(상태 검사 전에 전체 슬러프 + `json_decode`).
        $buf = self::readCapped($response->getBody());
        if ($buf === null) {
            throw new KeycloakTransportError(
                sprintf('JWKS response exceeds %d bytes', self::JWKS_MAX_BYTES),
            );
        }
        // ⚠️ 「JWKS response invalid」 는 접두로 남는다 — 소비자가 그 문구로 맞출 수 있다. 뒤에 원인을 붙여 503 과 깨진
        // 본문을 가른다(예전에는 같은 문구였다). 상태를 먼저 본다 — JSON 아닌 오류 본문도 상태로 말한다.
        if ($response->getStatusCode() !== 200) {
            throw new KeycloakTransportError(sprintf('JWKS response invalid: HTTP %d', $response->getStatusCode()));
        }
        $map = self::parse($buf);
        $this->adopt($map);
        $this->writeCache($buf, ($this->wallClock)());
    }

    /**
     * 공유 캐시 항목 `{"at":받은 유닉스 초,"doc":받은 그대로의 문서}` 를 읽어, 문서를 네트워크 본문과 **같은** 길(상한 ·
     * {@see parse()})로 판정한다. 없음 · 문자열 아님 · 항목/문서 상한 초과 · `at` 이 정수 아님 · 나이가 음수(미래 — 시계
     * 어긋남)이거나 수명 이상 · 래퍼 없는 문서(옛 형식) · 파싱 실패 · 캐시가 던진 예외는 모두 미스(null)다 — 캐시는 검증을
     * 실패시키지 않는다. 미스 뒤의 성공한 받기가 덮어쓴다.
     *
     * @return array{keys: array<string,array<string,mixed>>, age: int}|null kid → JWK 와 항목의 나이(초)
     */
    private function readCache(): ?array
    {
        if ($this->cache === null) {
            return null;
        }
        try {
            $entry = $this->cache->get($this->cacheKey());
        } catch (\Throwable) {
            return null;
        }
        if (!is_string($entry) || strlen($entry) > self::CACHE_ENTRY_MAX_BYTES) {
            return null;
        }
        $e = json_decode($entry, true);
        if (!is_array($e) || !is_int($e['at'] ?? null) || !is_string($e['doc'] ?? null)) {
            return null;
        }
        $age = ($this->wallClock)() - $e['at'];
        if ($age < 0 || $age >= self::JWKS_MAX_AGE_SECONDS || strlen($e['doc']) > self::JWKS_MAX_BYTES) {
            return null;
        }
        try {
            return ['keys' => self::parse($e['doc']), 'age' => $age];
        } catch (KeycloakTransportError) {
            return null;
        }
    }

    /**
     * 성공한 받기의 본문을 받은 그대로, 받은 시각과 함께 쓴다 — TTL 은 키 집합 수명이다(그 뒤의 항목은 어차피 미스다).
     * 캐시가 던지면 쓰지 않고 넘어간다(검증은 이미 성공했다).
     */
    private function writeCache(string $doc, int $at): void
    {
        if ($this->cache === null) {
            return;
        }
        $entry = json_encode(['at' => $at, 'doc' => $doc], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($entry === false) {
            return; // parse() 를 지난 문서라 UTF-8 이다 — 방어선
        }
        try {
            $this->cache->set($this->cacheKey(), $entry, self::JWKS_MAX_AGE_SECONDS);
        } catch (\Throwable) {
            // 미스와 같다 — 다음 프로세스가 다시 받는다
        }
    }

    /**
     * PSR-16 가 모든 구현에 요구하는 키는 `A-Z a-z 0-9 _ .` 로 64 자까지다 — 접두 11 자 + SHA-256 hex 앞 53 자(212 비트).
     */
    private function cacheKey(): string
    {
        return self::CACHE_KEY_PREFIX . substr(hash('sha256', $this->jwksUri), 0, 64 - strlen(self::CACHE_KEY_PREFIX));
    }

    /**
     * 수명은 적재가 끝난 이 시각부터다(강제 재조회도 다시 시작한다). 공유 캐시의 집합은 그 항목의 나이만큼 덜 산다 — IdP 에서
     * 받은 뒤 수명을 넘겨 쓰지 않는다.
     *
     * @param array<string,array<string,mixed>> $map
     * @param int $age 집합을 IdP 에서 받은 뒤 지난 초(이 프로세스가 받았으면 0)
     */
    private function adopt(array $map, int $age = 0): void
    {
        $this->keys = $map;
        $this->expiresAt = ($this->clock)() + (self::JWKS_MAX_AGE_SECONDS - $age);
    }

    /**
     * JWKS 본문을 kid → JWK 로 푼다 — 네트워크 본문과 공유 캐시의 문서가 **같이** 지나는 유일한 길이다.
     *
     * @return array<string,array<string,mixed>>
     *
     * @throws KeycloakTransportError 키 집합이 아니거나 쓸 수 있는 키가 없다
     */
    private static function parse(string $buf): array
    {
        $json = json_decode($buf, true);
        if (!is_array($json) || !isset($json['keys']) || !is_array($json['keys'])) {
            throw new KeycloakTransportError('JWKS response invalid: body is not a JWK set');
        }
        $map = [];
        foreach ($json['keys'] as $key) {
            if (!is_array($key)) {
                continue;
            }
            $jwk = self::stringKeyed($key);
            // ⚠️ 대칭(oct) 키는 검증 키가 아니다 — JWKS 는 공개 문서라 그 비밀은 비밀이 아니고, HS 를 허용한 소비자에게 그 키로
            // 서명한 위조 토큰이 통과했다(실측). Keycloak 은 oct 를 내지 않는다. 아래 「스키마 검사로 번지지 않는다」와 다른
            // 축이다 — 읽을 수 있느냐가 아니라 공개 문서의 키를 비밀 키로 쓰느냐다.
            if (($jwk['kty'] ?? null) === 'oct') {
                continue;
            }
            $kid = $jwk['kid'] ?? null;
            if (is_string($kid)) {
                $map[$kid] = $jwk;
            }
        }
        // ⚠️ **올릴 것이 0 개면 쓰지 않는다**(go/jwt.go 와 동형 — 그쪽 #380 픽스의 나머지 절반).
        // `[]` 는 배열이라 위 shape 검사를 그대로 통과하고, kid 없는 항목만 담긴 **비어 있지 않은**
        // 배열도 여기서 빈 맵이 된다 — 둘 다 같은 실패다. 200 + 빈 키셋을 주는 것은 키를 전부
        // 회수한 IdP 가 아니라 프록시·WAF·반쯤 뜬 realm 이고, 좋은 캐시를 덮으면 방금 검증되던
        // 토큰이 거부되며 refetch 게이트가 복구까지 막는다. 덮기 전에 전송 오류로 끊는다
        // (그러지 않으면 「unknown kid」로 **오분류**되어 전송 문제가 토큰 탓이 된다 — 실측).
        // ⚠️ 여기서 멈춘다 — `kty`·`n`·`e` 검증으로 번지면 JWKS 스키마 검사가 된다.
        if ($map === []) {
            // 원소가 있었는데 다 버려졌으면(kid 없음 · oct) 「키 없음」이 아니라 「쓸 수 있는 키 없음」이다.
            throw new KeycloakTransportError($json['keys'] === [] ? 'JWKS response contains no keys' : 'JWKS response contains no usable keys');
        }

        return $map;
    }

    /**
     * 본문을 많아야 상한+1 바이트까지 읽어 상한 이하면 그 바이트를, 넘으면 null 을 돌려준다(`TokenResponseCap::read` 와 같은 꼴).
     * 한 번의 청은 많아야 min(`JWKS_READ_CHUNK_BYTES`, 상한+1 − 이미 가져온 바이트)라 스트림에서 **가져오는** 바이트는 많아야
     * 상한+1 이다(PSR-7 `read()` 는 청한 것보다 많이 주지 않는다). ⚠️ 예전에는 청을 8,192 로 고정해 상한을 6,144 바이트 넘겨
     * 가져갔다(3×상한 본문에서 57,344). 청한 바이트의 **합**은 묶이지 않는다 — 적게 주는 스트림이면 다시 청한다.
     *
     * ⚠️ 끝(EOF)이 아닌 빈 읽기에서 멈추고 **실패한다** — EOF 를 알리지 않는 본문(막힌 논블로킹 소켓, 소비자가 주입한 클라이언트의
     * 지연 본문)에서 `eof()` 만 기다리면 돈다(실측 2026-10-09: 서버가 닫을 때까지 빈 읽기 1,651,136 번). 그때까지 읽은 바이트로
     * 판정하지 않는 이유: 끝을 보지 못한 본문의 앞부분이 받아들여진다(실측: 40,960 바이트에서 한 번 막힌 60,000 바이트 문서 — 예전에는
     * 상한 초과, 앞부분 판정은 수락). 끝을 찾은 빈 읽기(PHP 소켓은 그 읽기 뒤에야 `feof()` 가 참이다)는 정상 끝이다. SDK 가 만든
     * 클라이언트의 본문은 다 받아 둔 임시 스트림이라 끝이 아닌 빈 읽기가 없다(실측: 실제 HTTP 432 칸에서 0 번).
     *
     * @throws KeycloakTransportError 끝이 아닌 빈 읽기, 또는 본문을 읽다 난 오류 — 하위 예외는 정화된 사본으로만 단다(§4). 예전에는
     *   psr7 의 `\RuntimeException`(막힌 소켓의 `Unable to read from stream`)이 `JwtValidator::validate()` 밖으로 그대로 나갔다.
     */
    private static function readCapped(StreamInterface $body): ?string
    {
        $buf = '';
        $empty = false;
        $stalled = false;
        try {
            while (!$body->eof()) {
                if ($empty) {
                    $stalled = true;   // 빈 읽기 뒤에도 끝이 아니다 — 끝을 찾은 빈 읽기였다면 위 조건이 루프를 끝냈다
                    break;
                }
                $chunk = $body->read(min(self::JWKS_READ_CHUNK_BYTES, self::JWKS_MAX_BYTES + 1 - strlen($buf)));
                $empty = $chunk === '';
                $buf .= $chunk;
                if (strlen($buf) > self::JWKS_MAX_BYTES) {
                    return null;
                }
            }
        } catch (\Throwable $e) {
            throw new KeycloakTransportError('JWKS response could not be read', previous: SanitizedCause::of($e));
        }
        if ($stalled) {
            throw new KeycloakTransportError('JWKS response stalled before its end');
        }

        return $buf;
    }

    /**
     * json_decode(..., true)의 배열은 키 타입이 array-key(int|string)로만 추론된다.
     * 신뢰된 JWKS 키 객체는 항상 문자열 키이므로 정수 키(있다면)를 걸러 string-keyed로 좁힌다.
     *
     * @param array<array-key, mixed> $a
     * @return array<string, mixed>
     */
    private static function stringKeyed(array $a): array
    {
        $out = [];
        foreach ($a as $k => $v) {
            if (is_string($k)) {
                $out[$k] = $v;
            }
        }
        return $out;
    }
}
