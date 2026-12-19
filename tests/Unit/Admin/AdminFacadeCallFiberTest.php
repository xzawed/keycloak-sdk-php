<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Unit\Admin;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Xzawed\Keycloak\Internal\AdminResponseBody;

/**
 * "A facade call is running" belongs to the coroutine running it — registry php-facade-calls-process-global. A facade call
 * suspended mid-request (coroutines: Swoole, ReactPHP, Revolt — simulated here with PHP Fibers) must not make a `raw()`
 * request sent meanwhile by another coroutine a facade request. Before the fix the mark was one process-wide counter, so
 * that `raw()` request had its 3xx refused as if a facade call had sent it.
 */
final class AdminFacadeCallFiberTest extends TestCase
{
    public function testFacadeCallFiberSuspendedLeavesARawCallInAnotherFiberAlone(): void
    {
        $client = self::client(2);
        $facade = self::suspendedFacadeCall($client);
        $raw = new \Fiber(static fn (): int => $client->request('GET', 'http://kc.test/admin/realms/r/users')->getStatusCode());

        $facade->start();   // 파사드 호출이 요청 전에 멈췄다(fschmtt 의 토큰 그랜트가 I/O 를 하는 자리)
        $raw->start();      // 다른 코루틴의 raw() 요청 — 3xx 는 fschmtt 의 몫이다
        self::assertTrue($raw->isTerminated());
        self::assertSame(302, $raw->getReturn(), 'a raw() call in another fiber was refused as if a facade call sent it');

        self::assertFacadeRefusesTheRedirect($facade);
    }

    public function testFacadeCallFiberSuspendedLeavesARawCallOnTheMainStackAlone(): void
    {
        $client = self::client(2);
        $facade = self::suspendedFacadeCall($client);
        $facade->start();

        self::assertFalse(AdminResponseBody::inFacadeCall(), 'the main stack reads another fiber\'s facade call as its own');
        self::assertSame(302, $client->request('GET', 'http://kc.test/admin/realms/r/users')->getStatusCode());

        self::assertFacadeRefusesTheRedirect($facade);
    }

    public function testFacadeCallFiberOnTheMainStackLeavesARawCallInAFiberAlone(): void
    {
        $client = self::client(1);

        // 메인 스택의 파사드 호출이 이벤트 루프로 내려가 다른 코루틴을 돌리는 꼴 — 그 코루틴의 raw() 는 파사드가 아니다.
        $status = AdminResponseBody::facadeCall(static function () use ($client): int {
            $raw = new \Fiber(static fn (): int => $client->request('GET', 'http://kc.test/admin/realms/r/users')->getStatusCode());
            $raw->start();
            $status = $raw->getReturn();
            self::assertIsInt($status);

            return $status;
        });

        self::assertSame(302, $status);
    }

    public function testFacadeCallFiberMarkIsClearedWhenTheCallThrows(): void
    {
        $client = self::client(1);
        $facade = new \Fiber(static fn (): mixed => AdminResponseBody::facadeCall(static function (): never {
            \Fiber::suspend();

            throw new \LogicException('facade call failed');
        }));
        $facade->start();
        self::assertFalse(AdminResponseBody::inFacadeCall());

        try {
            $facade->resume();
            self::fail('the facade call did not throw');
        } catch (\LogicException $e) {
            self::assertSame('facade call failed', $e->getMessage());
        }

        self::assertFalse(AdminResponseBody::inFacadeCall(), 'the facade call\'s mark outlived it');
        self::assertSame(302, $client->request('GET', 'http://kc.test/admin/realms/r/users')->getStatusCode());
    }

    public function testFacadeCallFiberNestedCallsStayBalancedWithoutFibers(): void
    {
        $client = self::client(2);

        // 파이버 없는 경로는 그대로다 — 겹친 파사드 호출 안에서도 3xx 는 거부되고, 둘 다 끝나면 raw() 는 3xx 를 받는다.
        AdminResponseBody::facadeCall(static function () use ($client): void {
            AdminResponseBody::facadeCall(static fn (): bool => AdminResponseBody::inFacadeCall());
            self::assertTrue(AdminResponseBody::inFacadeCall(), 'the inner facade call ended the outer one\'s mark');
            try {
                $client->request('GET', 'http://kc.test/admin/realms/r/users');
                self::fail('a facade call took a 3xx as its answer');
            } catch (BadResponseException $e) {
                self::assertSame(302, $e->getResponse()->getStatusCode());
            }
        });

        self::assertFalse(AdminResponseBody::inFacadeCall());
        self::assertSame(302, $client->request('GET', 'http://kc.test/admin/realms/r/users')->getStatusCode());
    }

    /**
     * One facade call in its own Fiber — it suspends before its request, as fschmtt's token grant does I/O there.
     *
     * @return \Fiber<mixed, mixed, mixed, mixed>
     */
    private static function suspendedFacadeCall(GuzzleClient $client): \Fiber
    {
        return new \Fiber(static fn (): int => AdminResponseBody::facadeCall(static function () use ($client): int {
            \Fiber::suspend();

            return $client->request('GET', 'http://kc.test/admin/realms/r/users')->getStatusCode();
        }));
    }

    /** @param \Fiber<mixed, mixed, mixed, mixed> $facade */
    private static function assertFacadeRefusesTheRedirect(\Fiber $facade): void
    {
        try {
            $facade->resume();   // 파사드 호출 자신의 요청 — 3xx 는 여전히 오류다
            self::fail('the facade call took a 3xx as its answer');
        } catch (BadResponseException $e) {
            self::assertSame('admin response HTTP 302 is a redirect, which is not followed', $e->getMessage());
        }
    }

    private static function client(int $responses): GuzzleClient
    {
        $mock = new MockHandler(array_fill(0, $responses, new Response(302, ['Content-Length' => '0'], '')));
        $stack = HandlerStack::create($mock);
        $stack->push(AdminResponseBody::middleware(static fn (): bool => false), 'admin_response_body');

        return new GuzzleClient(['handler' => $stack, 'http_errors' => false]);
    }
}
