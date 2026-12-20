<?php

declare(strict_types=1);

/*
 * 다시 쓴 연결의 POST 를 떨어뜨리는 가짜 Keycloak(`ReusedConnectionPostTest`) — 원시 소켓 HTTP/1.1 서버다. 연결 여럿을 함께 본다
 * (`stream_select`): curl 은 쉬는 연결을 쥔 채 새 연결을 맺는다.
 *
 * 연결이 이미 요청 하나 이상에 답한 뒤 그 연결로 POST 가 오면, 요청을 다 읽고 **응답 바이트 없이** 닫는다 — 쉬는 동안 서버가 닫은 연결과
 * 클라이언트 쪽에서 구별되지 않는 실패다(서버는 그 POST 를 받았다). libcurl 은 그 POST 를 새 연결로 다시 보낸다(실측 2026-12-20, curl
 * 8.23.0 — `CURLOPT_FRESH_CONNECT` 를 단 POST 는 다시 쓴 연결에 실리지 않는다). 그 밖의 요청에는 답하고 연결을 열어 둔다.
 *
 * 실행: `php reused-post-drop-server.php <포트> <기록 파일>`. 요청마다 **답하기 전에** 한 줄을 남긴다 — `<연결 번호> <METHOD> <경로>`,
 * 떨어뜨린 것은 끝에 ` dropped`. 답보다 기록이 먼저라, 호출이 끝난 뒤 읽는 기록에 그 호출의 요청이 모두 있다.
 * 답: `…/token` POST 는 토큰 응답 · `…/token/introspect` POST 는 active · `…/logout` POST 는 204 · `…/users`·`…/groups` POST 는
 * 201 + Location · 그 밖의 GET 은 `{"keys":[]}`(`…/certs`) 또는 `{}`.
 */

$port = (int) ($argv[1] ?? 0);
$log = $argv[2] ?? '';
$server = stream_socket_server("tcp://127.0.0.1:$port", $errno, $errstr);
if ($server === false || $log === '') {
    fwrite(STDERR, "cannot listen: $errstr\n");
    exit(1);
}

$b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
$token = static function () use ($b64): string {
    $claims = $b64((string) json_encode(['exp' => time() + 300, 'iat' => time(), 'sub' => 'svc']));

    return $b64('{"alg":"RS256","typ":"JWT"}') . '.' . $claims . '.' . str_repeat('A', 43);
};

/** @return array{0: int, 1: string, 2: string} [상태, 머리 덧줄, 본문] */
$answer = static function (string $method, string $path) use ($token, $port): array {
    if ($method === 'POST' && str_ends_with($path, '/token/introspect')) {
        return [200, '', '{"active":true,"client_id":"c"}'];
    }
    if ($method === 'POST' && str_ends_with($path, '/protocol/openid-connect/token')) {
        return [200, '', (string) json_encode(['access_token' => $token(), 'token_type' => 'Bearer', 'expires_in' => 300, 'refresh_token' => $token()])];
    }
    if ($method === 'POST' && str_ends_with($path, '/logout')) {
        return [204, '', ''];
    }
    if ($method === 'POST' && preg_match('#/(users|groups)$#', $path) === 1) {
        return [201, "Location: http://127.0.0.1:$port$path/" . bin2hex(random_bytes(4)) . "\r\n", ''];
    }

    return [200, '', str_ends_with($path, '/certs') ? '{"keys":[]}' : '{}'];
};

/** @var array<int, resource> $socks */
$socks = [];
/** @var array<int, string> $bufs */
$bufs = [];
/** @var array<int, int> $served */
$served = [];
/** @var array<int, int> $nos */
$nos = [];
$next = 0;
while (true) {
    $read = [$server, ...array_values($socks)];
    $write = null;
    $except = null;
    if (stream_select($read, $write, $except, null) === false) {
        break;
    }
    foreach ($read as $s) {
        if ($s === $server) {
            $conn = @stream_socket_accept($server, 5);
            if ($conn !== false) {
                $socks[(int) $conn] = $conn;
                $bufs[(int) $conn] = '';
                $served[(int) $conn] = 0;
                $nos[(int) $conn] = ++$next;
            }
            continue;
        }
        $key = (int) $s;
        $chunk = fread($s, 65536);
        $buf = ($bufs[$key] ?? '') . (is_string($chunk) ? $chunk : '');
        $open = $chunk !== false && $chunk !== '';
        while ($open && ($end = strpos($buf, "\r\n\r\n")) !== false) {
            $head = substr($buf, 0, $end);
            $length = preg_match('/^content-length:\s*(\d+)/im', $head, $m) === 1 ? (int) $m[1] : 0;
            if (strlen($buf) < $end + 4 + $length) {
                break;
            }
            $buf = substr($buf, $end + 4 + $length);
            $line = strtok($head, "\r\n");
            [$method, $target] = explode(' ', $line === false ? '? ?' : $line, 3) + [1 => '?'];
            $path = (string) parse_url($target, PHP_URL_PATH);
            $no = $nos[$key] ?? 0;
            if ($method === 'POST' && ($served[$key] ?? 0) > 0) {
                file_put_contents($log, "$no $method $path dropped\n", FILE_APPEND | LOCK_EX);
                $open = false;
                break;
            }
            file_put_contents($log, "$no $method $path\n", FILE_APPEND | LOCK_EX);
            [$status, $extra, $body] = $answer($method, $path);
            $reason = [200 => 'OK', 201 => 'Created', 204 => 'No Content'][$status];
            $type = $body === '' ? '' : "Content-Type: application/json\r\n";
            $len = $status === 204 ? '' : 'Content-Length: ' . strlen($body) . "\r\n";
            fwrite($s, "HTTP/1.1 $status $reason\r\n$type$len$extra\r\n$body");
            $served[$key] = ($served[$key] ?? 0) + 1;
        }
        if ($open) {
            $bufs[$key] = $buf;
            continue;
        }
        fclose($s);
        unset($socks[$key], $bufs[$key], $served[$key], $nos[$key]);
    }
}
