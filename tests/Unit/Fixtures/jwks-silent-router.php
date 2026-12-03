<?php

declare(strict_types=1);

/*
 * The fake IdP of `JwksReadTimeoutTest` — a `php -S` router, in the style of `token-cap-router.php` (`KeycloakClient::create()`
 * builds its own Guzzle client, so there is no handler slot to inject into: it needs real HTTP).
 *
 * The JWKS request is accepted and answered with nothing for 10 s, then with a 503 — not one header byte arrives, so only the
 * client's read timeout can end the call early. Every other path is an immediate 404 (validation asks for nothing but the JWKS).
 * `tearDown()` ends this process when the test finishes, which releases the held connection.
 */

$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url(is_string($uri) ? $uri : '/', PHP_URL_PATH);
$path = is_string($path) ? $path : '/';

if (str_ends_with($path, '/protocol/openid-connect/certs')) {
    sleep(10);
    http_response_code(503);
    echo 'late';

    return;
}

http_response_code(404);
header('Content-Type: application/json');
echo '{"error":"not_found"}';
