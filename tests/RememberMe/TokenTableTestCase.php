<?php

declare(strict_types=1);

namespace TestCases\RememberMe;

use Dibi\Connection as DibiConnection;
use Lsr\Caching\Cache;
use Lsr\Core\Auth\RememberMe\DatabaseRememberTokenStore;
use Lsr\Db\Connection;
use Lsr\Serializer\Mapper;
use Nette\Caching\Storages\DevNullStorage;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Serializer\Serializer;

/**
 * A `user_tokens` table on in-memory SQLite, shaped like `migrations.remember-me.neon`.
 */
abstract class TokenTableTestCase extends TestCase
{
    protected Connection $connection;
    protected DatabaseRememberTokenStore $store;

    protected function setUp(): void {
        $config = ['driver' => 'pdo', 'dsn' => 'sqlite::memory:'];
        $this->connection = new Connection(new Cache(new DevNullStorage()), new Mapper(new Serializer()), $config);
        $this->connection->connection = new DibiConnection($config);
        $this->connection->query(
            <<<'SQL'
            CREATE TABLE user_tokens (
                id_token INTEGER PRIMARY KEY AUTOINCREMENT,
                id_user INTEGER NOT NULL,
                selector TEXT NOT NULL UNIQUE,
                validator_hash TEXT NOT NULL,
                prev_validator_hash TEXT DEFAULT NULL,
                rotated_at TEXT DEFAULT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT NOT NULL,
                expire TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT ''
            )
            SQL,
        );
        $this->store = new DatabaseRememberTokenStore('user_tokens', $this->connection);
    }

    /**
     * @return list<string>
     */
    protected function selectors(): array {
        /** @var list<string> $selectors */
        $selectors = $this->connection->query('SELECT selector FROM user_tokens ORDER BY id_token')->fetchPairs();
        return array_values($selectors);
    }
}
