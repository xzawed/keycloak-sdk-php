<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Internal;

use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

/**
 * How much of an admin response body is received — registry admin-response-body-unbounded. A body fschmtt does not read is
 * not received (the 2xx of a request other than GET·HEAD — commands discard the response and lookups are GET only: the
 * premise pin in `AdminResponseBodyTest`), and an error body (300 and up) is cut at the token response cap — requests
 * from `AdminClient::raw()` too. A GET's 2xx is received to the end, as now (user lists are legitimately large). The
 * token grant is not touched (that is `TokenResponseCap`'s job).
 *
 * curl hands over the response only once the transfer ends (the body flows into the sink before that), so the decision is
 * made **during** the transfer: `on_headers` looks at the final response's status — if a non-GET 2xx has a body it ends the
 * transfer (a body whose framing was announced, at the head; any other, at the first body byte), and at 300 or above it
 * receives the body with `TokenResponseCap::sink()` (it answers short on the write that holds cap + 1 bytes, so curl ends
 * the transfer and the stream handler ends the copy). Only the rejection of a transfer it ended **itself** that way is
 * revived, by attaching the kept body to the response received as the head — so that the outer `http_errors` and
 * `Admin\ErrorTranslation` choose by status. Any other rejection (a transport failure) is passed on as is.
 *
 * ⚠️ curl calls `on_headers` for heads that are not the final response too — an interim response (`100 Continue` —
 * Guzzle adds `Expect` to a request body of 1 MiB or more) and a proxy tunnel's `200 Connection established`
 * (`HTTPS_PROXY` for an https target). Taking that as the write's response and cutting returns the request as a success
 * without it ever reaching the server (measured — the version before both fixes did that). So 1xx is skipped (including
 * one framed in violation of the spec), a 2xx without framing (`framed`) is not cut at the head (a spec-conforming CONNECT
 * 200 has no framing — RFC 9110 §9.3.6), and a request a proxy can step into is never cut at the head at all
 * (`mayUseProxy`) — the head of a proxy that violates the spec and frames that 200 cannot be told apart from the origin
 * server's (flagged by Grok leg 2 — it returned 200 as a success without even sending the PUT past the tunnel). A 2xx not
 * cut at the head is cut at the first byte when body bytes arrive (so an unframed 204 does not lose the connection) — a
 * CONNECT's response passes no bytes to the sink. The price: behind a proxy, a 2xx that stalls without body bytes holds on
 * until the read timeout, as before the fix.
 * ⚠️ `CURLOPT_SUPPRESS_CONNECT_HEADERS`, which hides the CONNECT head, is not used — it is outside Guzzle's curl option
 * allow list, so it raises E_USER_DEPRECATED on every request and guzzlehttp/guzzle 8 rejects it (flagged by Grok leg 3 ·
 * measured). With the stream handler, PHP's http wrapper reads and discards the CONNECT head (php-src
 * `ext/standard/http_fopen_wrapper.c`).
 * ⚠️ A 2xx without a body (Keycloak's write responses — an unframed 204 · a 201 with `Content-Length: 0`) is not cut at
 * the head — there is nothing to cut, and cutting only makes curl lose the connection it would use for the next request.
 * ⚠️ The sink does not throw — curl received the body to the end even with that exception (measured). The stream handler
 * stops copying on the sink's short write (cap · first-byte refusal) from guzzlehttp/psr7 2.11 on (`copyToStream`, which
 * retries a short write) — older versions read a body that announced its Content-Length to the end, and only the
 * amount held is capped.
 *
 * A facade call (`Admin\ErrorTranslation::call` runs it through `facadeCall()`) takes no 3xx as an answer — registry
 * go-admin-3xx-read-as-success. Redirects are not followed (`HttpOptions`) and `http_errors` raises only from 400 up, so a
 * 3xx reached fschmtt as an answer: a lookup deserialized its body into the representation it returned and a command
 * dropped it — all 25 facade calls returned as if they had succeeded (measured: 300 · 302 without `Location` · 399).
 * Here the final response of a request a facade call sends, if it is a 3xx, is refused with a Guzzle
 * `BadResponseException` carrying it (after its body is held, as above), and `Admin\ErrorTranslation` turns that into a
 * `KeycloakAdminError` with the status, as it does a 4xx without a class of its own. It is decided when the request is
 * sent, so every request of the call — fschmtt's re-GET after an import or update too — is judged the same way.
 * The same facade call passes a 2xx to a GET on to fschmtt only when its media type is `application/json`
 * (`refuseNotJsonMedia` — batch v), and the GET of a facade read (`shaped()`) only when the body's top-level JSON value
 * has the read's shape, and for a list read every element is a JSON object (`refuseOtherShape` — batch w · registry
 * admin-list-element-shape-divergent).
 * ⚠️ No admin response body is decompressed (compression) — every request here sends `Accept-Encoding: identity` and
 * Guzzle's `decode_content` is false (on curl no `CURLOPT_ENCODING`, on the stream handler no `InflateStream`). Guzzle's
 * default decoded every coding, and success bodies have no byte cap (lists are legitimately large), so ≈64 KB of gzip
 * inflated into a 64 MiB user list (measured on main 44847300: peak 70 MB, collection returned). A coded 2xx that arrives
 * anyway reaches fschmtt as its raw bytes, which no JSON reader takes — the `not json` error. An error body is kept raw too,
 * capped on the bytes received (before, the cap counted decoded bytes). Token grants are not touched.
 * ⚠️ A `raw()` call is not a facade call: it keeps fschmtt's reading of a 3xx (and of any 2xx media type). The count of running
 * facade calls is kept per PHP Fiber (`\Fiber::getCurrent()`); outside any Fiber the sending call stack decides — registry
 * php-facade-calls-process-global. A process-wide count made a `raw()` request sent by one coroutine (ReactPHP · Revolt ·
 * Swoole) while another coroutine's facade call was suspended mid-request a facade request, its 3xx refused
 * (`AdminFacadeCallFiberTest`).
 *
 * @internal
 */
final class AdminResponseBody
{
    /** A list read's shape — its 2xx body's top-level JSON value is an array of JSON objects (`shaped()`). */
    public const LIST = '[';

    /** A get read's shape — its 2xx body's top-level JSON value is an object (`shaped()`). */
    public const OBJECT = '{';

    /**
     * 파이버마다 지금 도는 파사드 호출의 수(0 이면 항목이 없다) — 약한 키라 끝난 파이버의 항목은 파이버와 함께 사라진다.
     *
     * @var \WeakMap<\Fiber<mixed, mixed, mixed, mixed>, int>|null
     */
    private static ?\WeakMap $fiberFacadeCalls = null;

    /**
     * Runs one admin facade call — a 3xx answer to any request it sends is refused (class docblock).
     *
     * ⚠️ `$fn` captures what the call sends (a representation can hold a password or a client secret) — the same reason
     * as `Admin\ErrorTranslation::call`.
     *
     * @template T
     * @param callable():T $fn
     * @return T
     */
    public static function facadeCall(#[\SensitiveParameter] callable $fn): mixed
    {
        $fiber = \Fiber::getCurrent();   // 들어간 파이버에서 나온다 — 같은 값으로 센다
        self::countFacadeCall($fiber, 1);
        try {
            return $fn();
        } finally {
            self::countFacadeCall($fiber, -1);
        }
    }

    /**
     * Is a facade call running in this Fiber, or — outside any Fiber — on this call stack (class docblock).
     * `AdminTokenStorage` reads it. Outside a Fiber the stack decides: a Swoole coroutine is not a PHP Fiber and sees only
     * its own stack. Inside a Fiber the per-Fiber count decides: a Fiber's backtrace runs on into the frames of whatever
     * started or resumed it (measured — a Fiber started inside a main-stack facade call saw its `facadeCall` frame).
     */
    public static function inFacadeCall(): bool
    {
        $fiber = \Fiber::getCurrent();
        if ($fiber === null) {
            foreach (debug_backtrace(\DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
                if (($frame['class'] ?? null) === self::class && $frame['function'] === 'facadeCall') {
                    return true;
                }
            }

            return false;
        }

        return self::$fiberFacadeCalls !== null && isset(self::$fiberFacadeCalls[$fiber]);
    }

    /** @param \Fiber<mixed, mixed, mixed, mixed>|null $fiber */
    private static function countFacadeCall(?\Fiber $fiber, int $by): void
    {
        if ($fiber === null) {
            return;   // 파이버 밖은 호출 스택이 판정한다(`inFacadeCall`)
        }
        $calls = self::$fiberFacadeCalls ??= new \WeakMap();
        $count = ($calls[$fiber] ?? 0) + $by;
        if ($count > 0) {
            $calls[$fiber] = $count;
        } else {
            unset($calls[$fiber]);
        }
    }

    /**
     * Runs the GET of one facade read inside a facade call — the 2xx body of a GET it sends is passed on to fschmtt only
     * when its top-level JSON value has `$shape`, every element a JSON object for `LIST` (`refuseOtherShape`). fschmtt maps
     * any JSON value into a representation or collection (a string read as a get → an empty User · an object read as a list
     * → a collection of empty Users · a `null` element → an empty User),
     * so the shape is judged here, on the body before fschmtt decodes it. Keycloak 26.6 answers the eleven facade reads
     * with an array (list) or an object (get).
     *
     * ⚠️ Only the read's own GET may run inside — not fschmtt's version detection (`GET /admin/serverinfo`, an object
     * whatever the read), which `Admin\ErrorTranslation::read` runs first.
     *
     * The shape is not process-wide state: it travels on this call's own stack — the read runs inside `listRead()` or
     * `objectRead()`, and the middleware, which Guzzle runs synchronously inside the `request()` that sends the GET, takes
     * the innermost of those frames (`shapeOfThisCall`). So reads interleaved in one process (coroutines — PHP Fibers) each
     * keep their own shape (`AdminReadShapeInterleavingTest`); a static used to hand one read the other's shape, and its
     * `finally` then left the other with none.
     * ⚠️ A Fiber's backtrace is not its own stack alone — it runs on into the frames of whatever started or resumed it
     * (measured: past a `Fiber->start` · `Fiber->resume` · `Fiber->throw` frame), so the scan stops at the first frame of
     * class `Fiber`. Without that, a coroutine started or resumed inside another call's read took that read's shape
     * (registry php-shape-backtrace-crosses-fiber · `AdminReadShapeFiberBoundaryTest`).
     *
     * @template T
     * @param self::LIST|self::OBJECT $shape
     * @param callable():T $fn
     * @return T
     */
    public static function shaped(string $shape, #[\SensitiveParameter] callable $fn): mixed
    {
        return $shape === self::LIST ? self::listRead($fn) : self::objectRead($fn);
    }

    /**
     * The frame that carries `LIST` — its name is what `shapeOfThisCall` looks for (do not rename or inline it).
     *
     * @template T
     * @param callable():T $fn
     * @return T
     */
    private static function listRead(#[\SensitiveParameter] callable $fn): mixed
    {
        return $fn();
    }

    /**
     * The frame that carries `OBJECT` — its name is what `shapeOfThisCall` looks for (do not rename or inline it).
     *
     * @template T
     * @param callable():T $fn
     * @return T
     */
    private static function objectRead(#[\SensitiveParameter] callable $fn): mixed
    {
        return $fn();
    }

    /**
     * 이 요청을 보내는 호출의 읽기 모양 — 호출 스택에서 가장 안쪽의 `listRead` · `objectRead` 프레임(없으면 null). 인자는 읽지 않는다
     * (`DEBUG_BACKTRACE_IGNORE_ARGS` — 프레임 이름이 모양이다). ⚠️ 파이버의 backtrace 는 자기 스택에서 끝나지 않고 그 파이버를
     * 시작·재개한 호출의 프레임으로 이어진다(실측 PHP 8.3: `Fiber->start` · `Fiber->resume` · `Fiber->throw` 프레임 너머) — 그래서
     * `Fiber` 클래스의 첫 프레임(이 파이버의 경계)에서 멈춘다. 파이버 밖의 스택에는 그 프레임이 없다(등록부 php-shape-backtrace-crosses-fiber
     * · `AdminReadShapeFiberBoundaryTest`).
     */
    private static function shapeOfThisCall(): ?string
    {
        foreach (debug_backtrace(\DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
            $class = $frame['class'] ?? null;
            if ($class === \Fiber::class) {
                return null;   // 이 파이버를 시작·재개한 쪽의 프레임 — 그 읽기는 이 요청의 것이 아니다
            }
            if ($class !== self::class) {
                continue;
            }
            if ($frame['function'] === 'listRead') {
                return self::LIST;
            }
            if ($frame['function'] === 'objectRead') {
                return self::OBJECT;
            }
        }

        return null;
    }

    /**
     * Admin handler-stack middleware — requests picked by `$isTokenRequest` (fschmtt's token grant) are sent as they are.
     *
     * @param \Closure(RequestInterface): bool $isTokenRequest
     * @return \Closure(callable(RequestInterface, array<string, mixed>): PromiseInterface): (\Closure(RequestInterface, array<string, mixed>): PromiseInterface)
     */
    public static function middleware(\Closure $isTokenRequest): \Closure
    {
        return static fn (callable $handler): \Closure => static function (RequestInterface $request, array $options) use ($handler, $isTokenRequest): PromiseInterface {
            if ($isTokenRequest($request)) {
                return self::promise($handler($request, $options));
            }
            // 압축을 풀지 않는다(클래스 docblock 「compression」) — 묻는 것은 identity 뿐이고, 그래도 온 압축 본문은 날것으로 둔다.
            $request = $request->withHeader('Accept-Encoding', 'identity');
            $options['decode_content'] = false;
            $facade = self::inFacadeCall();   // 이 파이버의 파사드 호출이 보내는 요청 — 그 답의 3xx 를 거부한다(클래스 docblock)
            $shape = $facade ? self::shapeOfThisCall() : null;   // 파사드 읽기의 GET — 그 2xx 본문의 최상위 모양(`shaped()`)
            $direct = !self::mayUseProxy($options);   // 프록시가 끼어들 수 있으면 머리에서 끊지 않는다 — 클래스 docblock
            $head = null;     // 최종 응답의 머리
            $error = false;   // 300 이상 — 본문을 상한에서 자른다
            $unread = false;  // fschmtt 가 읽지 않는 2xx 본문 — 받지 않는다
            $cut = false;     // 이 미들웨어가 2xx 의 전송을 끊었다 — 그 거부만 머리로 되살린다
            // 2xx 본문을 받는 요청 — fschmtt 의 조회(GET)와, 본문이 없는 HEAD(RFC 9110 §9.3.2 — `raw()->resource()` 의 명령이 보낸다).
            $reads = \in_array($request->getMethod(), ['GET', 'HEAD'], true);
            $options['on_headers'] = static function (ResponseInterface $response) use (&$head, &$error, &$unread, &$cut, $reads, $direct): void {
                if ($response->getStatusCode() < 200) {
                    return;   // 중간 응답 — 클래스 docblock
                }
                $head = $response;
                $error = $response->getStatusCode() >= 300;
                // 본문 없다는 2xx 도 싱크는 바이트를 받지 않는다 — 스트림 처리기는 `Content-Length: 0` 을 길이 미상으로 보고 EOF 까지
                // 복사한다(Guzzle `StreamHandler::drain`). 머리에서 끊는 것은 틀을 알린 본문뿐이다.
                $unread = !$error && !$reads;
                if ($unread && $direct && !self::bodiless($response) && self::framed($response)) {
                    $cut = true;
                    throw new \RuntimeException('admin response body left unread');   // 본문 전에 전송을 끝낸다
                }
            };
            $plain = Utils::streamFor(Utils::tryFopen('php://temp', 'r+'));   // Guzzle 의 기본 싱크와 같다
            $capped = TokenResponseCap::sink();
            $options['sink'] = FnStream::decorate($plain, [
                // ⚠️ 화살표 함수로 바꾸지 말 것 — 그것은 `$error`·`$unread` 를 만들 때의 값(거짓)으로 잡는다.
                'write' => static function (string $data) use (&$error, &$unread, &$cut, $capped, $plain): int {
                    if ($unread) {
                        $cut = true;
                        return 0;   // GET·HEAD 가 아닌 요청의 2xx 본문 바이트(틀이 없는 본문 · 본문 없다는 응답 뒤) — 받지 않고 끝낸다
                    }

                    return $error ? $capped->write($data) : $plain->write($data);
                },
            ]);

            return self::promise($handler($request, $options))->then(
                static function (ResponseInterface $response) use (&$error, $capped): ResponseInterface {
                    return $error ? self::withKept($response, $capped) : $response;
                },
                static function (mixed $reason) use (&$head, &$error, &$cut, $capped): ResponseInterface|PromiseInterface {
                    if ($head instanceof ResponseInterface && $cut) {
                        return $head->withBody(Utils::streamFor(''));
                    }
                    if ($head instanceof ResponseInterface && $error && TokenResponseCap::overflowed($capped)) {
                        return self::withKept($head, $capped);   // 싱크의 짧은 쓰기에 curl 이 끊은 전송
                    }

                    return Create::rejectionFor($reason);
                },
            )->then(static function (ResponseInterface $response) use ($request, $facade, $shape): ResponseInterface {
                // 본문을 붙든 뒤에 본다 — 위의 두 갈래(끝까지 온 응답 · 상한에서 끊고 되살린 머리)가 같이 지난다.
                return $facade ? self::refuseOtherShape($request, self::refuseNotJsonMedia($request, self::refuseRedirect($request, $response)), $shape) : $response;
            });
        };
    }

    /**
     * 파사드 호출의 답으로 3xx 를 받지 않는다(클래스 docblock) — 그 응답을 단 Guzzle 예외로 거부하고 `Admin\ErrorTranslation` 이
     * 상태를 실은 `KeycloakAdminError` 로 바꾼다. 400 이상은 바깥의 http_errors 몫이다 — 여기서 먼저 던지면 4xx·5xx 의 형이 바뀐다.
     */
    private static function refuseRedirect(RequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $status = $response->getStatusCode();
        if ($status >= 300 && $status < 400) {
            throw new BadResponseException(sprintf('admin response HTTP %d is a redirect, which is not followed', $status), $request, $response);
        }

        return $response;
    }

    /**
     * 파사드 호출의 GET 이 받은 2xx 는 미디어 타입이 `application/json` 일 때만 fschmtt 에 넘긴다(묶음 v — security.md 「Admin
     * success body」). 판정은 토큰 응답과 하나다(`TokenContentType::isJson` — 모든 줄을 `", "` 로 이은 값, 쉼표가 어디든 있으면
     * 아니다 · 헤더 없음도 아니다). 아니면 완전한 JSON 이어도 쓰지 않는다 — fschmtt 는 Content-Type 을 보지 않고 본문을 푼다
     * (`QueryExecutor`), 그래서 `text/plain` · `application/problem+json` · 헤더 없는 2xx 가 표현으로 읽혔다(main f43ec4f5 실측).
     *
     * 던지는 것은 감사한 라이브러리 밖의 예외라 `Admin\ErrorTranslation` 의 마지막 그물이 받는다 — 2xx 본문 `not json` 이 fschmtt 의
     * 역직렬화 실패로 가는 바로 그 그물이라 형 · 메시지 · 코드가 같다(`KeycloakAdminError` "admin request failed unexpectedly",
     * 0). 원인 사본은 이 메시지를 옮기지 않는다(`SanitizedCause`) — 받은 값도 본문도 싣지 않는다. 빈 본문 · 공백만인 본문은
     * fschmtt 가 풀다 같은 그물로 간다.
     *
     * 파사드 호출이 보내는 GET 전부다 — 조회와, import · update 뒤 fschmtt 의 다시 읽기(그 본문도 fschmtt 가 풀어 import 가
     * 돌려준다)와 버전 탐지(`/admin/serverinfo`)도. 쓰기 자신의 2xx(POST · PUT · DELETE)는 보지 않는다. `raw()` 는 파사드 호출이
     * 아니라 그대로다(3xx 와 같은 경계 — 클래스 docblock).
     */
    private static function refuseNotJsonMedia(RequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $status = $response->getStatusCode();
        if ($request->getMethod() === 'GET' && $status >= 200 && $status < 300 && !TokenContentType::isJson($response->getHeaderLine('Content-Type'))) {
            throw new \UnexpectedValueException('admin response Content-Type is not application/json');
        }

        return $response;
    }

    /**
     * 파사드 읽기(`shaped()`)의 GET 이 받은 2xx 는 본문의 최상위 JSON 값이 그 읽기의 모양일 때만 fschmtt 에 넘긴다(묶음 w — 목록은
     * 배열, get 은 객체; `null` 도 아니다). 미디어 타입 판정(`refuseNotJsonMedia`) 뒤에 선다. 던지는 것은 그것과 같은 그물로 가
     * `not json` 과 같은 형 · 메시지 · 코드 · 상태다 — 본문의 값은 싣지 않는다.
     *
     * 거부하는 것은 **완전한 JSON 텍스트**인데 최상위(목록은 원소까지 — 아래)가 다른 모양인 본문뿐이다. 최상위 값은 JSON 공백
     * (RFC 8259 §2 — SP · HTAB · LF · CR) 뒤의 첫 바이트가 정한다(배열은 `[`, 객체는 `{` 로만 열린다) — get 은 그것이 맞으면 더 보지
     * 않는다(그 뒤가 JSON 이 아니면 fschmtt 가 푼다). 맞지 않으면 본문 전체가 JSON 텍스트인지 fschmtt 와 같은 판정(`json_validate`, 깊이 512 — Symfony
     * `JsonDecode` 의 기본)으로 본다: JSON 텍스트가 아닌 본문(`not json` · `[x` · 잘린 본문 · 빈 본문 · BOM · UTF-8 아님)은
     * main 그대로 fschmtt 의 디코더로 가 같은 오류 · 같은 원인 사본이 된다(리뷰 지적 — 첫 바이트만 보면 `not json` 의 원인이
     * 바뀌었다). get 이 전체를 읽는 것은 모양이 틀린 본문뿐이다 — fschmtt 도 그 본문을 통째로 읽는다.
     *
     * 목록 읽기는 원소도 본다(등록부 admin-list-element-shape-divergent): `[` 로 열린 JSON 텍스트의 원소가 하나라도 JSON 객체가
     * 아니면(`null` · 수 · 문자열 · 참거짓 · 배열) 같은 거부다 — fschmtt 는 그것을 빈 표현으로 옮겼다(`listHoldsNonObject`). 그래서
     * 목록은 본문을 늘 통째로 풀어 본다(fschmtt 도 한 번 더 푼다).
     */
    private static function refuseOtherShape(RequestInterface $request, ResponseInterface $response, ?string $shape): ResponseInterface
    {
        $status = $response->getStatusCode();
        if ($shape === null || $request->getMethod() !== 'GET' || $status < 200 || $status >= 300) {
            return $response;
        }
        $body = $response->getBody();
        $opening = self::opening($body);
        if ($opening !== $shape ? self::isJsonText($body) : $shape === self::LIST && self::listHoldsNonObject($body)) {
            throw new \UnexpectedValueException('admin response JSON value is not the shape of the read');
        }

        return $response;
    }

    /**
     * `[` 로 열린 본문이 JSON 텍스트이고 그 원소 중 JSON 객체가 아닌 것이 있는가 — 객체를 `\stdClass` 로 푸는 `json_decode`(배열 원소
     * `[]` 는 PHP 배열, 객체 원소 `{}` 는 `\stdClass` 라 둘이 갈린다; 연관 배열로 풀면 `{}` 와 `[]` 가 같은 `[]` 다), 깊이는 fschmtt 와
     * 같은 512. JSON 텍스트가 아니면 거짓 — main 그대로 fschmtt 의 디코더가 그 오류를 낸다. 읽은 뒤 되감는다.
     */
    private static function listHoldsNonObject(StreamInterface $body): bool
    {
        $body->rewind();
        $text = $body->getContents();
        $body->rewind();
        try {
            $value = json_decode($text, false, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return false;
        }
        foreach (\is_array($value) ? $value : [] as $element) {
            if (!$element instanceof \stdClass) {
                return true;
            }
        }

        return false;
    }

    /** 본문 전체가 JSON 텍스트인가 — fschmtt 가 푸는 깊이(512)로. 읽은 뒤 되감는다. */
    private static function isJsonText(StreamInterface $body): bool
    {
        $body->rewind();
        $text = $body->getContents();
        $body->rewind();

        return json_validate($text, 512);
    }

    /** 본문의 JSON 공백 뒤 첫 바이트(없으면 `''`) — 읽은 뒤 되감아 fschmtt 가 처음부터 읽게 한다. 읽기는 `''` 에서 멈춘다(`eof()` 만으로는 돈다). */
    private static function opening(StreamInterface $body): string
    {
        $body->rewind();
        $first = '';
        while (($chunk = $body->read(8192)) !== '') {
            $skip = strspn($chunk, " \t\n\r");
            if ($skip < \strlen($chunk)) {
                $first = $chunk[$skip];
                break;
            }
        }
        $body->rewind();

        return $first;
    }

    /**
     * 본문이 없다고 머리가 말하는 응답 — `Content-Length: 0`. 204 는 따로 가르지 않는다: 규격대로면 204 에는 틀이 없어(`framed`)
     * 머리에서 끊기지 않고, 규격을 어겨 길이를 단 204 는 끊어도 결과가 같다(실측: 어느 쪽이든 다음 요청은 새 연결로 간다).
     */
    private static function bodiless(ResponseInterface $response): bool
    {
        return $response->getHeaderLine('Content-Length') === '0';
    }

    /**
     * 이 요청에 프록시가 끼어들 수 있는가 — 요청 옵션 `proxy` 의 프록시(Guzzle `Client` 가 `HTTPS_PROXY`·CLI 의 `HTTP_PROXY` 를 거기로
     * 옮긴다 · `no` 목록만으로는 프록시가 아니다)나, 그 옵션이 정하지 않을 때 Guzzle·libcurl 이 읽는 환경변수. 넓게 본다 — 이 요청에
     * 쓰이지 않을 프록시(다른 스킴 · `no` 목록에 든 호스트)도 「끼어들 수 있다」: 틀리게 「없다」고 하면 머리에서 끊어 규격을 어긴
     * 프록시의 CONNECT 200 에 속고, 틀리게 「있다」고 하면 첫 바이트에서 끊을 뿐이다.
     *
     * @param array<mixed> $options
     */
    private static function mayUseProxy(array $options): bool
    {
        $proxy = $options['proxy'] ?? null;
        if (\is_string($proxy) && $proxy !== '') {
            return true;
        }
        if (\is_array($proxy)) {
            foreach ($proxy as $url) {   // 스킴별 프록시 URL — `no` 는 호스트 배열이라 여기서 걸러진다
                if (\is_string($url) && $url !== '') {
                    return true;
                }
            }
        }
        foreach (['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'] as $name) {
            $value = \getenv($name);
            if (\is_string($value) && $value !== '') {
                return true;
            }
        }

        return false;
    }

    /**
     * 본문의 틀을 머리가 알리는 응답 — 본문이 온다고 알렸으니 머리에서 끊는다(프록시가 끼어들 수 없을 때만 — `mayUseProxy`).
     * 규격대로인 204 에는 틀이 없다(RFC 9110 §8.6 —
     * Keycloak 26.6 의 쓰기 204 도 그렇다). Guzzle 은 압축을 풀 때 Content-Length 를 `X-Encoded-Content-Length` 로 옮긴다.
     * ⚠️ PHP 의 http 래퍼(스트림 처리기)는 청크를 풀며 `Transfer-Encoding` 을 머리에 남기지 않는다 — 그 응답은 여기서 틀이 없다고
     * 보여 첫 본문 바이트에서 끊는다(`AdminResponseBodyTest::headStallRows`).
     */
    private static function framed(ResponseInterface $response): bool
    {
        return $response->hasHeader('Content-Length') || $response->hasHeader('Transfer-Encoding') || $response->hasHeader('X-Encoded-Content-Length');
    }

    /**
     * 오류 응답에 남긴 본문(상한 싱크의 앞 `TOKEN_RESPONSE_MAX_BYTES` 바이트)을 단다 — `Content-Length` 가 있으면 남긴 길이로 맞춘다.
     * 서버가 알린 길이를 그대로 두면 `raw()` 소비자가 그 응답을 다시 내보낼 때 상대가 오지 않을 바이트를 기다리거나 잘린 전송으로
     * 실패한다(연결이 살아 있으면 상대의 타임아웃까지 · 닫히면 그 자리에서). 없으면(청크) 더하지 않는다.
     */
    private static function withKept(ResponseInterface $response, StreamInterface $capped): ResponseInterface
    {
        $capped->rewind();
        $kept = substr($capped->getContents(), 0, TokenResponseCap::TOKEN_RESPONSE_MAX_BYTES);
        $response = $response->withBody(Utils::streamFor($kept));

        return $response->hasHeader('Content-Length') ? $response->withHeader('Content-Length', (string) \strlen($kept)) : $response;
    }

    /** `TokenResponseCap::promise` 와 같은 정규화 — 핸들러의 반환을 약속으로 세운다. */
    private static function promise(mixed $result): PromiseInterface
    {
        return $result instanceof PromiseInterface ? $result : Create::promiseFor($result);
    }
}
