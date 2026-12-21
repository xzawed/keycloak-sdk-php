<?php

declare(strict_types=1);

/*
 * bearer 문법 시험(`Admin/AdminBearerGrammarTest`)의 가짜 IdP — `php -S` 라우터다.
 *
 * ⚠️ 왜 Guzzle 핸들러가 아니라 프로세스인가: `KeycloakClient::create()`·`AdminClient` 는 Guzzle 을 스스로 만들어 핸들러를 넣을
 * 자리가 없다(`hostile-idp-router.php` 와 같은 이유).
 *
 * 상태는 `BG_STATE` 디렉터리의 `state.json` — `{"body_hex": 토큰 응답 본문의 hex, "status"?: 상태, "type"?: Content-Type}`.
 * `"type": null` 이면 Content-Type 을 내지 않는다(`Admin/AdminGrantContentTypeTest`). `"admin_hex"` 가 있으면 admin GET 은
 * `"admin_status"`(없으면 200) · `"admin_type"`(없으면 `application/json` · `null` 이면 Content-Type 없음) · 그 바이트다
 * (`Admin/AdminRestCharsetTest`) — 없으면 `[]`.
 * 토큰 엔드포인트는 그 바이트를 그대로 낸다 — 상태 · 형식을 안 주면 200 · `application/json`(hex 인 까닭: 잘못된 UTF-8 바이트도
 * 그대로 실어야 한다). 모든 요청은 라우팅 앞에서 `requests.log` 에
 * `[메서드, 경로, Authorization 값의 hex 또는 null, 날것 쿼리 문자열, 본문의 hex]` 한 줄로 남는다(hex 인 까닭: 받은 바이트를 그대로 대조한다).
 */

$dir = getenv('BG_STATE');
if (!is_string($dir) || $dir === '') {
    http_response_code(500);

    return;
}
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url(is_string($uri) ? $uri : '/', PHP_URL_PATH);
$path = is_string($path) ? $path : '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$method = is_string($method) ? $method : 'GET';
$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? null;
$query = $_SERVER['QUERY_STRING'] ?? '';
$input = (string) file_get_contents('php://input');   // 5th field: the request body's hex (`Admin/AdminTlsClientAuthTest` reads the grant form)
file_put_contents($dir . '/requests.log', json_encode([$method, $path, is_string($auth) ? bin2hex($auth) : null, is_string($query) ? $query : '', bin2hex($input)], JSON_THROW_ON_ERROR) . "\n", FILE_APPEND | LOCK_EX);

$state = json_decode((string) file_get_contents($dir . '/state.json'), true);
$body = is_array($state) && is_string($state['body_hex'] ?? null) ? hex2bin($state['body_hex']) : false;
if ($body === false) {
    http_response_code(500);

    return;
}

if (str_ends_with($path, '/protocol/openid-connect/token')) {
    http_response_code(is_int($state['status'] ?? null) ? $state['status'] : 200);
    if (array_key_exists('type', $state) && $state['type'] === null) {
        // `"type": null` — no Content-Type at all (`php -S` adds `default_mimetype` unless it is empty).
        ini_set('default_mimetype', '');
        header_remove('Content-Type');
    } elseif (is_array($state['type'] ?? null)) {
        // A list — one Content-Type field line each, in order (`RepeatedMemberNameTest` duplicate_content_type cells). With no
        // `default_charset` PHP sends each line as given (it appends `;charset=UTF-8` to a `text/*` one otherwise).
        ini_set('default_charset', '');
        foreach ($state['type'] as $line) {
            header('Content-Type: ' . (is_string($line) ? $line : ''), false);
        }
    } else {
        header('Content-Type: ' . (is_string($state['type'] ?? null) ? $state['type'] : 'application/json'));
    }
    echo $body;
} elseif ($path === '/admin/serverinfo') {
    // fschmtt 는 첫 자원 접근 전에 서버 버전을 묻는다 — 토큰 부여가 거기서 난다.
    header('Content-Type: application/json');
    echo '{"systemInfo":{"version":"26.6.0"}}';
} elseif (str_starts_with($path, '/admin/')) {
    if ($method === 'GET' && is_string($state['admin_hex'] ?? null)) {
        // `"admin_hex"` (+ `"admin_type"`, `"admin_status"`) — every admin GET answers `admin_status` (200 when absent) with
        // exactly these bytes under exactly this Content-Type (`Admin/AdminRestCharsetTest`; hex for the same reason as
        // `body_hex`). With no `default_charset` PHP sends the value as given (it appends `;charset=UTF-8` to a `text/*` one
        // otherwise). `"admin_type": null` — no Content-Type at all, as `"type": null` above.
        http_response_code(is_int($state['admin_status'] ?? null) ? $state['admin_status'] : 200);
        ini_set('default_charset', '');
        if (array_key_exists('admin_type', $state) && $state['admin_type'] === null) {
            ini_set('default_mimetype', '');
            header_remove('Content-Type');
        } else {
            header('Content-Type: ' . (is_string($state['admin_type'] ?? null) ? $state['admin_type'] : 'application/json'));
        }
        echo (string) hex2bin($state['admin_hex']);
    } elseif ($method === 'GET') {
        header('Content-Type: application/json');
        echo '[]';
    } else {
        http_response_code(204);
    }
} else {
    http_response_code(404);
}
