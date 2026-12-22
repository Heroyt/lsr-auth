<?php

declare(strict_types=1);

namespace TestCases;

use Dibi\Connection as DibiConnection;
use Dibi\Row;
use Lsr\Caching\Cache;
use Lsr\Core\Auth\Models\User;
use Lsr\Core\Auth\Services\Auth;
use Lsr\Db\Connection;
use Lsr\Db\DB;
use Lsr\Interfaces\SessionInterface;
use Lsr\Serializer\Mapper;
use Nette\Caching\Storages\DevNullStorage;
use Nette\Security\Passwords;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionProperty;
use Symfony\Component\Serializer\Normalizer\ObjectNormalizer;
use Symfony\Component\Serializer\Serializer;

final class AuthLoginRememberTest extends TestCase
{
    public function test_remember_asks_the_session_for_a_lifetime_in_seconds_not_a_timestamp(): void {
        $session = $this->createMock(SessionInterface::class);
        $session->expects(self::once())->method('setParams')->with(30 * 86_400);

        $this->login($session, remember: true);
    }

    public function test_login_without_remember_leaves_the_session_lifetime_alone(): void {
        $session = $this->createMock(SessionInterface::class);
        $session->expects(self::never())->method('setParams');

        $this->login($session, remember: false);
    }

    private function login(SessionInterface $session, bool $remember): void {
        $passwords = new Passwords();
        $config = ['driver' => 'pdo', 'dsn' => 'sqlite::memory:'];
        $connection = new Connection(new Cache(new DevNullStorage()), new Mapper(new Serializer([new ObjectNormalizer()])), $config);
        $connection->connection = new DibiConnection($config);
        $connection->query('CREATE TABLE login_test_users (id_user INTEGER, email TEXT, password TEXT)');
        $connection->query(
            'INSERT INTO login_test_users VALUES (1, %s, %s)',
            'a@example.com',
            $passwords->hash('secret'),
        );

        $db = new ReflectionProperty(DB::class, 'db');
        $previous = $db->getValue();
        $db->setValue(null, $connection);
        try {
            $auth = new Auth($session, $passwords, LoginTestUser::class);
            self::assertTrue($auth->login('a@example.com', 'secret', $remember));
        } finally {
            $db->setValue(null, $previous);
        }
    }
}

final class LoginTestUser extends User
{
    public const string TABLE = 'login_test_users';

    public static function get(int $id, ?Row $row = null): static {
        $user = (new ReflectionClass(static::class))->newInstanceWithoutConstructor();
        $user->id = $id;
        $user->email = 'a@example.com';
        return $user;
    }

    public static function getPrimaryKey(): string {
        return 'id_user';
    }
}
