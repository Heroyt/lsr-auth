<?php

declare(strict_types=1);

namespace TestCases;

use Lsr\Core\Auth\Models\User;
use Lsr\Core\Auth\Services\Auth;
use Lsr\Interfaces\SessionInterface;
use Nette\Security\Passwords;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

/**
 * One Auth instance serves several requests, as in a long-lived (RoadRunner) worker.
 */
final class AuthWorkerLifecycleTest extends TestCase
{
    /** @var array<string, mixed> Session data of the current request */
    private array $sessionData = [];

    public function test_first_request_of_a_fresh_worker_sees_its_signed_in_user(): void {
        $auth = new Auth($this->session(), new Passwords(), WorkerTestUser::class);
        // The container ran the init() setup when the worker created the service, before any request.
        $auth->init();

        $this->sessionData = ['usr' => serialize(WorkerTestUser::create(1))];

        self::assertSame(1, $auth->getLoggedIn()?->id);
    }

    public function test_user_of_a_previous_request_does_not_leak_into_the_next_session(): void {
        $auth = new Auth($this->session(), new Passwords(), WorkerTestUser::class);

        // Alice's request on a page with the LoggedIn middleware.
        $this->sessionData = ['usr' => serialize(WorkerTestUser::create(1))];
        $auth->init();
        self::assertSame(1, $auth->getLoggedIn()?->id);

        // A visitor without a signed-in session, on a page without the middleware.
        $this->sessionData = [];
        self::assertFalse($auth->loggedIn());
        self::assertSame([], $auth->getRights());

        // Bob's request.
        $this->sessionData = ['usr' => serialize(WorkerTestUser::create(2))];
        self::assertSame(2, $auth->getLoggedIn()?->id);
    }

    public function test_subclass_init_reading_the_user_ends_when_the_session_drops_writes(): void {
        $session = $this->createStub(SessionInterface::class);
        // The stored value differs from the user's fresh serialization, and writes are not kept.
        $stored = str_replace('fetched', 'stored!', serialize(WorkerTestUser::create(1)));
        $session->method('get')->willReturnCallback(
            static fn (string $key, mixed $default = null): mixed => $key === 'usr' ? $stored : $default,
        );
        $auth = new class ($session, new Passwords(), WorkerTestUser::class) extends Auth {
            public int $inits = 0;

            public function init(): void {
                $this->inits++;
                parent::init();
                $this->getLoggedIn();
            }
        };

        self::assertSame(1, $auth->getLoggedIn()?->id);
        self::assertLessThanOrEqual(2, $auth->inits);
    }

    private function session(): SessionInterface {
        $session = $this->createStub(SessionInterface::class);
        $session->method('get')->willReturnCallback(
            fn (string $key, mixed $default = null): mixed => $this->sessionData[$key] ?? $default,
        );
        $session->method('set')->willReturnCallback(function (string $key, mixed $value): void {
            $this->sessionData[$key] = $value;
        });
        $session->method('delete')->willReturnCallback(function (string $key): void {
            unset($this->sessionData[$key]);
        });
        return $session;
    }
}

/**
 * A user that serializes to its ID and never touches the database.
 */
final class WorkerTestUser extends User
{
    public static function create(int $id): self {
        $user = new ReflectionClass(self::class)->newInstanceWithoutConstructor();
        $user->id = $id;
        return $user;
    }

    public function fetch(bool $refresh = false): void {
    }

    /**
     * @return array{id: int, email: string}
     */
    public function __serialize(): array {
        assert($this->id !== null);
        return ['id' => $this->id, 'email' => 'fetched'];
    }

    /**
     * @param  array{id: int}  $data
     */
    public function __unserialize(array $data): void {
        $this->id = $data['id'];
    }

    public function getRights(): array {
        return ['users.read'];
    }
}
