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
 * A facade read's expected shape belongs to that read alone — two reads interleaved in one process (coroutines; simulated
 * here with PHP Fibers) must not see each other's shape. Before the fix the shape was one process-wide static: read A
 * (list) suspended before its GET (where fschmtt's token grant does I/O), read B (get) set its shape, and A's list was judged
 * as a get and refused; A's `finally` then restored the shape it had found (none), so B's GET was judged by no shape at all
 * and a list body passed as a get.
 */
final class AdminReadShapeInterleavingTest extends TestCase
{
    private const LIST_BODY = '[{"id":"a"}]';

    public function testInterleavedReadsEachKeepTheirOwnShape(): void
    {
        $client = self::client(2);
        $list = self::read($client, AdminResponseBody::LIST);
        $get = self::read($client, AdminResponseBody::OBJECT);

        $list->start();
        $get->start();
        $list->resume();   // 목록 읽기의 GET — 목록 본문은 그 모양이다
        self::assertTrue($list->isTerminated());
        self::assertSame(self::LIST_BODY, $list->getReturn(), 'the list read took the get read\'s shape');

        try {
            $get->resume();   // get 읽기의 GET — 목록 본문은 get 의 모양이 아니다
            self::fail('a list body passed a get read — it lost its shape when the list read ended');
        } catch (\UnexpectedValueException $e) {
            self::assertSame('admin response JSON value is not the shape of the read', $e->getMessage());
        }
    }

    public function testAReadOutsideAnyShapedScopeIsNotJudgedByAnotherReadsShape(): void
    {
        $client = self::client(1);
        $get = new \Fiber(static fn (): mixed => AdminResponseBody::facadeCall(
            static fn (): mixed => AdminResponseBody::shaped(AdminResponseBody::OBJECT, static fn (): mixed => \Fiber::suspend()),
        ));
        $get->start();   // get 읽기가 모양을 세우고 멈췄다

        // 같은 프로세스의 다른 파사드 호출 — 모양 없는 GET(fschmtt 의 버전 탐지 · import 뒤 다시 읽기)은 모양으로 판정되지 않는다.
        $body = AdminResponseBody::facadeCall(static fn (): string => (string) $client->request('GET', 'http://kc.test/admin/realms/r/users')->getBody());

        self::assertSame(self::LIST_BODY, $body);
        $get->resume();
        self::assertTrue($get->isTerminated());
    }

    /**
     * One facade read in its own Fiber — it suspends before its GET, as fschmtt's token grant does I/O there; another
     * coroutine runs in between.
     *
     * @param AdminResponseBody::LIST|AdminResponseBody::OBJECT $shape
     * @return \Fiber<mixed, mixed, mixed, mixed>
     */
    private static function read(GuzzleClient $client, string $shape): \Fiber
    {
        return new \Fiber(static fn (): string => AdminResponseBody::facadeCall(
            static fn (): string => AdminResponseBody::shaped($shape, static function () use ($client): string {
                \Fiber::suspend();

                return (string) $client->request('GET', 'http://kc.test/admin/realms/r/users')->getBody();
            }),
        ));
    }

    private static function client(int $responses): GuzzleClient
    {
        $mock = new MockHandler(array_fill(0, $responses, new Response(200, ['Content-Type' => 'application/json'], self::LIST_BODY)));
        $stack = HandlerStack::create($mock);
        $stack->push(AdminResponseBody::middleware(static fn (): bool => false), 'admin_response_body');

        return new GuzzleClient(['handler' => $stack, 'http_errors' => false]);
    }
}
