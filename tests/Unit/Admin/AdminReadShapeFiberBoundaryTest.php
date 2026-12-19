<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Internal\AdminResponseBody;

/**
 * A facade read's shape does not cross into a Fiber — registry php-shape-backtrace-crosses-fiber. A Fiber's
 * `debug_backtrace()` runs on past its own stack into the frames of whatever started or resumed it (`Fiber->start` ·
 * `Fiber->resume` · `Fiber->throw`, measured), so a coroutine started or resumed while another call's `listRead`/`objectRead`
 * was on the stack had its own facade GET judged by that outer read's shape: an object refused as "not the shape of the read".
 */
final class AdminReadShapeFiberBoundaryTest extends TestCase
{
    private const OBJECT_BODY = '{"id":"a"}';

    private const LIST_BODY = '[{"id":"a"}]';

    public function testShapeFiberStartedInsideAListReadDoesNotTakeItsShape(): void
    {
        $client = self::client(self::OBJECT_BODY);

        // 목록 읽기가 이벤트 루프로 내려가 다른 코루틴을 시작한 꼴 — 그 코루틴의 모양 없는 파사드 GET(버전 탐지 · import 뒤 다시 읽기)
        $body = self::insideOuterRead(AdminResponseBody::LIST, static function () use ($client): string {
            $fiber = new \Fiber(static fn (): string => self::facadeGet($client));
            $fiber->start();

            return self::fiberReturn($fiber);
        });

        self::assertSame(self::OBJECT_BODY, $body, 'a fiber started inside a list read took the list read\'s shape');
    }

    public function testShapeFiberStartedInsideAnObjectReadDoesNotTakeItsShape(): void
    {
        $client = self::client(self::LIST_BODY);

        $body = self::insideOuterRead(AdminResponseBody::OBJECT, static function () use ($client): string {
            $fiber = new \Fiber(static fn (): string => self::facadeGet($client));
            $fiber->start();

            return self::fiberReturn($fiber);
        });

        self::assertSame(self::LIST_BODY, $body, 'a fiber started inside a get read took the get read\'s shape');
    }

    public function testShapeFiberResumedInsideAListReadDoesNotTakeItsShape(): void
    {
        $client = self::client(self::OBJECT_BODY);
        $fiber = new \Fiber(static fn (): string => AdminResponseBody::facadeCall(static function () use ($client): string {
            \Fiber::suspend();   // fschmtt 의 토큰 그랜트가 I/O 를 하는 자리

            return (string) $client->request('GET', 'http://kc.test/admin/serverinfo')->getBody();
        }));
        $fiber->start();   // 메인 스택에서 시작해 요청 전에 멈췄다

        // 다른 호출의 목록 읽기 안에서 이벤트 루프가 그 코루틴을 깨운다
        $body = self::insideOuterRead(AdminResponseBody::LIST, static function () use ($fiber): string {
            $fiber->resume();

            return self::fiberReturn($fiber);
        });

        self::assertSame(self::OBJECT_BODY, $body, 'a fiber resumed inside a list read took the list read\'s shape');
    }

    public function testShapeFiberReadInsideTheFiberKeepsItsOwnShape(): void
    {
        $client = self::client(self::OBJECT_BODY, 2);

        // 파이버 안의 읽기는 그 파이버의 모양으로 판정된다 — 바깥이 목록이어도 get 은 객체를 받는다.
        $body = self::insideOuterRead(AdminResponseBody::LIST, static function () use ($client): string {
            $fiber = new \Fiber(static fn (): string => self::facadeRead($client, AdminResponseBody::OBJECT));
            $fiber->start();

            return self::fiberReturn($fiber);
        });
        self::assertSame(self::OBJECT_BODY, $body);

        // 그리고 파이버 안의 목록 읽기는 객체를 여전히 거부한다 — 경계에서 멈춘 것이 파이버 자신의 모양까지 지우지 않는다.
        try {
            self::insideOuterRead(AdminResponseBody::OBJECT, static function () use ($client): string {
                $fiber = new \Fiber(static fn (): string => self::facadeRead($client, AdminResponseBody::LIST));
                $fiber->start();

                return self::fiberReturn($fiber);
            });
            self::fail('a list read inside a fiber passed an object body');
        } catch (\UnexpectedValueException $e) {
            self::assertSame('admin response JSON value is not the shape of the read', $e->getMessage());
        }
    }

    /**
     * Runs `$fn` inside a facade read of `$shape` on the main stack — its own GET is never sent.
     *
     * @param AdminResponseBody::LIST|AdminResponseBody::OBJECT $shape
     * @param callable(): string $fn
     */
    private static function insideOuterRead(string $shape, callable $fn): string
    {
        return AdminResponseBody::facadeCall(static fn (): string => AdminResponseBody::shaped($shape, $fn));
    }

    /** A facade call's GET outside any read (fschmtt's version detection · the re-GET after an import). */
    private static function facadeGet(GuzzleClient $client): string
    {
        return AdminResponseBody::facadeCall(static fn (): string => (string) $client->request('GET', 'http://kc.test/admin/serverinfo')->getBody());
    }

    /** @param AdminResponseBody::LIST|AdminResponseBody::OBJECT $shape */
    private static function facadeRead(GuzzleClient $client, string $shape): string
    {
        return AdminResponseBody::facadeCall(static fn (): string => AdminResponseBody::shaped(
            $shape,
            static fn (): string => (string) $client->request('GET', 'http://kc.test/admin/realms/r/users')->getBody(),
        ));
    }

    /** @param \Fiber<mixed, mixed, mixed, mixed> $fiber */
    private static function fiberReturn(\Fiber $fiber): string
    {
        self::assertTrue($fiber->isTerminated());
        $body = $fiber->getReturn();
        self::assertIsString($body);

        return $body;
    }

    private static function client(string $body, int $responses = 1): GuzzleClient
    {
        $mock = new MockHandler(array_fill(0, $responses, new Response(200, ['Content-Type' => 'application/json'], $body)));
        $stack = HandlerStack::create($mock);
        $stack->push(AdminResponseBody::middleware(static fn (): bool => false), 'admin_response_body');

        return new GuzzleClient(['handler' => $stack, 'http_errors' => false]);
    }
}
