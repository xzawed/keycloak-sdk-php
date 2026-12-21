<?php

declare(strict_types=1);

/*
 * 클라이언트 인증서를 **요구하는** 가짜 Keycloak(`MtlsTest`) — `tls://` 원시 소켓 HTTP/1.1 서버, 연결 하나씩 차례로 본다.
 *
 * 서버 인증서 · CA 는 `Fixtures/tls`(`scripts/test/gen-test-tls.sh`)이고 서버 키는 시험이 표지(`TESTING KEY` → `PRIVATE KEY`)를 되돌려
 * 임시 파일로 넘긴다. 핸드셰이크는 `stream_socket_accept` 가 한다 — 실패하면 `FAIL <OpenSSL 메시지>` 한 줄을 남기고 요청 처리까지
 * 가지 않는다. 처리한 요청은 답하기 **전에** `HIT <METHOD> <대상> <상대 인증서 CN>` 한 줄을 남긴다. 답은 JSON 하나 + `Connection: close`:
 * POST 는 토큰 응답, `…/certs` 는 쓸 수 있는 EC 키 하나(kid `other`)의 JWKS, 그 밖의 GET 은 `[]`.
 *
 * 실행: `php mtls-server.php <포트> <서버 키 파일> <기록 파일>`.
 */

$port = (int) ($argv[1] ?? 0);
$serverKey = $argv[2] ?? '';
$log = $argv[3] ?? '';
$tls = __DIR__ . '/tls';

$context = stream_context_create(['ssl' => [
    'local_cert' => "$tls/server.pem",
    'local_pk' => $serverKey,
    'cafile' => "$tls/ca.pem",
    'verify_peer' => true,
    'verify_peer_name' => false,
    'allow_self_signed' => false,
    'capture_peer_cert' => true,
]]);
$server = stream_socket_server("tls://127.0.0.1:$port", $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
if ($server === false || $log === '') {
    fwrite(STDERR, "cannot listen: $errstr\n");
    exit(1);
}

$b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
$token = static function () use ($b64): string {
    $claims = $b64((string) json_encode(['exp' => time() + 300, 'iat' => time(), 'sub' => 'svc']));

    return $b64('{"alg":"RS256","typ":"JWT"}') . '.' . $claims . '.' . str_repeat('A', 43);
};
/** 서버 키의 EC 공개점 좌표 하나(x · y) — JWKS 에 실을 쓸 수 있는 키다. */
$coordinate = static function (string $name) use ($serverKey): string {
    $key = openssl_pkey_get_private((string) file_get_contents($serverKey));
    $details = $key === false ? false : openssl_pkey_get_details($key);
    $ec = is_array($details) && is_array($details['ec'] ?? null) ? $details['ec'] : [];
    $value = $ec[$name] ?? null;
    if (!is_string($value)) {
        throw new RuntimeException('server key is not an EC key');
    }

    return $value;
};
$jwks = (string) json_encode(['keys' => [[
    'kty' => 'EC', 'crv' => 'P-256', 'kid' => 'other', 'use' => 'sig', 'alg' => 'ES256',
    'x' => $b64($coordinate('x')), 'y' => $b64($coordinate('y')),
]]]);
/**
 * 상대 인증서의 CN(받은 연결의 문맥 옵션에서), 없으면 `-`.
 *
 * @param array<mixed> $options
 */
$peerCn = static function (array $options): string {
    $ssl = $options['ssl'] ?? null;
    $peer = is_array($ssl) ? ($ssl['peer_certificate'] ?? null) : null;
    $parsed = $peer instanceof OpenSSLCertificate ? openssl_x509_parse($peer) : false;
    $subject = is_array($parsed) && is_array($parsed['subject'] ?? null) ? $parsed['subject'] : [];
    $cn = $subject['CN'] ?? null;

    return is_string($cn) ? $cn : '-';
};
$write = static function (string $line) use ($log): void {
    // LOCK_EX 를 걸지 않는다 — Windows 의 잠금은 강제라 그 사이 시험의 읽기가 errno=13 으로 실패했다(쓰는 쪽은 이 프로세스 하나다).
    file_put_contents($log, $line . "\n", FILE_APPEND);
};

// 부모(시험)가 `proc_terminate` 로 끝낸다 — 그 전까지 돈다.
for (;;) {
    $error = '';
    set_error_handler(static function (int $no, string $message) use (&$error): bool {
        $error .= $message . ' ';

        return true;
    });
    $conn = stream_socket_accept($server, -1);
    restore_error_handler();
    if ($conn === false) {
        $write('FAIL ' . trim($error));
        continue;
    }
    stream_set_timeout($conn, 5);
    $requestLine = trim((string) fgets($conn));
    if ($requestLine === '') {
        // 실측: 클라이언트가 서버 인증서를 거부하고 끊으면 accept 가 스트림을 돌려줄 때가 있다 — 요청은 오지 않았다.
        $write('FAIL no request (the client aborted the handshake)');
        fclose($conn);
        continue;
    }
    [$method, $target] = array_pad(explode(' ', $requestLine), 2, '');
    $length = 0;
    while (($line = fgets($conn)) !== false && $line !== "\r\n") {
        if (stripos($line, 'content-length:') === 0) {
            $length = (int) trim(substr($line, 15));
        }
    }
    while ($length > 0 && ($chunk = fread($conn, $length)) !== false && $chunk !== '') {
        $length -= strlen($chunk);
    }
    $write("HIT $method $target " . $peerCn(stream_context_get_options($conn)));
    $body = $method === 'POST'
        ? (string) json_encode(['access_token' => $token(), 'token_type' => 'Bearer', 'expires_in' => 300])
        : (str_ends_with($target, '/certs') ? $jwks : '[]');
    fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " . strlen($body)
        . "\r\nConnection: close\r\n\r\n" . $body);
    fclose($conn);
}
