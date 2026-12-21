<?php

declare(strict_types=1);

/*
 * Guzzle 기본 핸들러와 SDK 스택(tlsCaFile 있음 · 없음)의 모양을 JSON 하나로 낸다(`MtlsTest`) — 시험이 `-d` 로 curl 함수 ·
 * `allow_url_fopen` 을 바꾼 PHP 로 띄운다(그 판정은 프로세스 안에서 바꿀 수 없다). 모양은 `MtlsTest::shape()` 그대로다.
 *
 * 실행: `php [-d …] handler-shapes.php <CA 파일>`.
 */

use GuzzleHttp\HandlerStack;
use Xzawed\Keycloak\Http\HttpOptions;
use Xzawed\Keycloak\KeycloakConfig;
use Xzawed\Keycloak\Tests\Unit\MtlsTest;

require dirname(__DIR__, 3) . '/vendor/autoload.php';

$ca = $argv[1] ?? '';
$shape = static fn (HandlerStack $stack): mixed => (new ReflectionMethod(MtlsTest::class, 'shape'))
    ->invoke(null, (new ReflectionProperty($stack, 'handler'))->getValue($stack));

echo json_encode([
    'default' => $shape(HandlerStack::create()),
    'set' => $shape(HttpOptions::stack(new KeycloakConfig('https://kc.example', 'r', 'c', tlsCaFile: $ca))),
    'unset' => $shape(HttpOptions::stack(new KeycloakConfig('https://kc.example', 'r', 'c'))),
], \JSON_THROW_ON_ERROR);
