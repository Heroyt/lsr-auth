<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe;

use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;
use Dibi\Row;
use InvalidArgumentException;
use Lsr\Db\Connection;
use Lsr\Db\DB;
use UnexpectedValueException;

/**
 * {@see RememberTokenStore} on `lsr/db`. Table layout: see `migrations.remember-me.neon` and the README.
 *
 * Times are written and compared as `Y-m-d H:i:s` strings in UTC, computed in PHP: nothing depends on the database
 * session time zone or on `NOW()`, and string comparison orders them correctly on MySQL and SQLite alike.
 *
 * The connection is resolved on every call, so one instance can live in a long-running worker.
 */
final readonly class DatabaseRememberTokenStore implements RememberTokenStore
{
    private const string FORMAT = 'Y-m-d H:i:s';

    /**
     * @param string            $table      Table name; quoted by the database layer
     * @param Connection|null  $connection Defaults to the main {@see DB} connection
     *
     * @throws InvalidArgumentException For an empty table name
     */
    public function __construct(
        private string $table = 'user_tokens',
        private ?Connection $connection = null,
    ) {
        if ($table === '') {
            throw new InvalidArgumentException('The remember-me token table name must not be empty.');
        }
    }

    public function insert(RememberToken $token): void {
        $this->connection()->insert(
            $this->table,
            [
                'id_user'             => $token->userId,
                'selector'            => $token->selector,
                'validator_hash'      => $token->validatorHash,
                'prev_validator_hash' => $token->prevValidatorHash,
                'rotated_at'          => $token->rotatedAt === null ? null : self::toDb($token->rotatedAt),
                'created_at'          => self::toDb($token->createdAt),
                'last_used_at'        => self::toDb($token->lastUsedAt),
                'expire'              => self::toDb($token->expiresAt),
                'label'               => $token->label,
            ],
        );
    }

    public function find(string $selector): ?RememberToken {
        $rows = $this->connection()
            ->query('SELECT * FROM %n WHERE [selector] = %s', $this->table, $selector)
            ->fetchAll();
        return $rows === [] ? null : self::hydrate($rows[0]);
    }

    public function rotate(
        string $selector,
        string $expectedValidatorHash,
        string $newValidatorHash,
        int $now,
        int $newExpiresAt,
    ): bool {
        // One UPDATE whose WHERE names the expected current hash is the compare-and-swap: the database lets only one of
        // concurrent statements match the row, the others see the new hash and change nothing.
        $affected = $this->connection()->update(
            $this->table,
            [
                'validator_hash'      => $newValidatorHash,
                'prev_validator_hash' => $expectedValidatorHash,
                'rotated_at'          => self::toDb($now),
                'last_used_at'        => self::toDb($now),
                'expire'              => self::toDb($newExpiresAt),
            ],
            ['[selector] = %s AND [validator_hash] = %s', $selector, $expectedValidatorHash],
        );
        return $affected === 1;
    }

    public function delete(string $selector, ?int $userId = null): bool {
        $where = $userId === null
            ? ['[selector] = %s', $selector]
            : ['[selector] = %s AND [id_user] = %i', $selector, $userId];
        return $this->connection()->delete($this->table, $where) > 0;
    }

    public function deleteAllForUser(int $userId, ?string $exceptSelector = null): int {
        $where = $exceptSelector === null
            ? ['[id_user] = %i', $userId]
            : ['[id_user] = %i AND [selector] <> %s', $userId, $exceptSelector];
        return $this->connection()->delete($this->table, $where);
    }

    public function findByUser(int $userId, int $now): array {
        $rows = $this->connection()
            ->query(
                'SELECT * FROM %n WHERE [id_user] = %i AND [expire] > %s ORDER BY [last_used_at] DESC, [id_token] DESC',
                $this->table,
                $userId,
                self::toDb($now),
            )
            ->fetchAll();
        return array_map(self::hydrate(...), $rows);
    }

    public function purge(int $now, ?int $createdBefore = null): int {
        $where = $createdBefore === null
            ? ['[expire] <= %s', self::toDb($now)]
            : ['[expire] <= %s OR [created_at] <= %s', self::toDb($now), self::toDb($createdBefore)];
        return $this->connection()->delete($this->table, $where);
    }

    private function connection(): Connection {
        return $this->connection ?? DB::getConnection();
    }

    /**
     * @param array<string, mixed>|Row $row
     */
    private static function hydrate(array|Row $row): RememberToken {
        $row = $row instanceof Row ? $row->toArray() : $row;
        $prev = $row['prev_validator_hash'] ?? null;
        $rotatedAt = $row['rotated_at'] ?? null;
        $label = $row['label'] ?? '';

        return new RememberToken(
            self::integer($row['id_user'] ?? null, 'id_user'),
            self::text($row['selector'] ?? null, 'selector'),
            self::text($row['validator_hash'] ?? null, 'validator_hash'),
            is_string($prev) && $prev !== '' ? $prev : null,
            $rotatedAt === null ? null : self::fromDb($rotatedAt),
            self::fromDb($row['created_at'] ?? null),
            self::fromDb($row['last_used_at'] ?? null),
            self::fromDb($row['expire'] ?? null),
            is_string($label) ? $label : '',
        );
    }

    /**
     * @return non-empty-string
     */
    private static function text(mixed $value, string $column): string {
        if ( ! is_string($value) || $value === '') {
            throw new UnexpectedValueException(sprintf('Column "%s" of the remember-me table is empty or not text.', $column));
        }
        return $value;
    }

    private static function integer(mixed $value, string $column): int {
        if (is_int($value)) {
            return $value;
        }
        if (is_string($value) && ctype_digit($value)) {
            return (int) $value;
        }
        throw new UnexpectedValueException(sprintf('Column "%s" of the remember-me table is not an integer.', $column));
    }

    private static function toDb(int $timestamp): string {
        return gmdate(self::FORMAT, $timestamp);
    }

    private static function fromDb(mixed $value): int {
        // Some drivers return datetime columns as DateTimeInterface; both forms hold the stored UTC wall clock.
        if ($value instanceof DateTimeInterface) {
            $value = $value->format(self::FORMAT);
        }
        if ( ! is_string($value)) {
            throw new UnexpectedValueException('A datetime column of the remember-me table is empty or not text.');
        }
        $date = DateTimeImmutable::createFromFormat('!' . self::FORMAT, $value, new DateTimeZone('UTC'));
        if ($date === false) {
            throw new UnexpectedValueException(sprintf('Unexpected datetime "%s" in the remember-me table.', $value));
        }
        return $date->getTimestamp();
    }
}
