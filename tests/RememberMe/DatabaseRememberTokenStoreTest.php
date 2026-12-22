<?php

declare(strict_types=1);

namespace TestCases\RememberMe;

use Lsr\Core\Auth\RememberMe\DatabaseRememberTokenStore;
use Lsr\Core\Auth\RememberMe\RememberToken;
use Throwable;

final class DatabaseRememberTokenStoreTest extends TokenTableTestCase
{
    private const int NOW = 1_800_000_000;

    public function test_token_round_trips_and_times_are_stored_as_utc_wall_clock(): void {
        $token = $this->token('a', 7, expiresAt: self::NOW + 100, label: 'Safari on macOS');
        $this->store->insert($token);

        self::assertEquals($token, $this->store->find($this->selector('a')));
        self::assertSame(
            gmdate('Y-m-d H:i:s', self::NOW + 100),
            $this->connection->query('SELECT expire FROM user_tokens')->fetchSingle(),
        );
    }

    public function test_unknown_selector_is_not_found(): void {
        self::assertNull($this->store->find($this->selector('missing')));
    }

    public function test_duplicate_selector_fails_and_keeps_the_original(): void {
        $this->store->insert($this->token('a', 1, label: 'original'));

        try {
            $this->store->insert($this->token('a', 2, label: 'impostor'));
            self::fail('A duplicate selector must be rejected.');
        } catch (Throwable) {
            $stored = $this->store->find($this->selector('a'));
            self::assertNotNull($stored);
            self::assertSame(1, $stored->userId);
            self::assertSame('original', $stored->label);
        }
    }

    public function test_rotate_is_a_compare_and_swap_only_one_caller_wins(): void {
        $token = $this->token('a', 1);
        $this->store->insert($token);
        $selector = $this->selector('a');
        $old = $token->validatorHash;

        // Two workers hold the same cookie and both try to rotate it.
        $first = $this->store->rotate($selector, $old, $this->hash('new-1'), self::NOW + 5, self::NOW + 1000);
        $second = $this->store->rotate($selector, $old, $this->hash('new-2'), self::NOW + 5, self::NOW + 2000);

        self::assertTrue($first);
        self::assertFalse($second);
        $stored = $this->store->find($selector);
        self::assertNotNull($stored);
        self::assertSame($this->hash('new-1'), $stored->validatorHash);
        self::assertSame($old, $stored->prevValidatorHash);
        self::assertSame(self::NOW + 5, $stored->rotatedAt);
        self::assertSame(self::NOW + 5, $stored->lastUsedAt);
        self::assertSame(self::NOW + 1000, $stored->expiresAt);
        self::assertSame($token->createdAt, $stored->createdAt);
    }

    public function test_rotate_with_a_wrong_expected_hash_or_unknown_selector_changes_nothing(): void {
        $token = $this->token('a', 1);
        $this->store->insert($token);

        self::assertFalse($this->store->rotate($this->selector('a'), $this->hash('wrong'), $this->hash('n'), self::NOW, self::NOW + 1));
        self::assertFalse($this->store->rotate($this->selector('zzz'), $token->validatorHash, $this->hash('n'), self::NOW, self::NOW + 1));
        self::assertEquals($token, $this->store->find($this->selector('a')));
    }

    public function test_delete_by_selector_optionally_restricted_to_the_owner(): void {
        $this->store->insert($this->token('a', 1));
        $this->store->insert($this->token('b', 2));

        self::assertFalse($this->store->delete($this->selector('a'), 2));
        self::assertNotNull($this->store->find($this->selector('a')));
        self::assertTrue($this->store->delete($this->selector('a'), 1));
        self::assertTrue($this->store->delete($this->selector('b')));
        self::assertFalse($this->store->delete($this->selector('b')));
        self::assertSame([], $this->selectors());
    }

    public function test_delete_all_for_user_touches_only_that_user_and_can_keep_one_device(): void {
        $this->store->insert($this->token('a', 1));
        $this->store->insert($this->token('b', 1));
        $this->store->insert($this->token('c', 1));
        $this->store->insert($this->token('d', 2));

        self::assertSame(2, $this->store->deleteAllForUser(1, $this->selector('b')));
        self::assertSame([$this->selector('b'), $this->selector('d')], $this->selectors());
        self::assertSame(1, $this->store->deleteAllForUser(1));
        self::assertSame(0, $this->store->deleteAllForUser(1));
        self::assertSame([$this->selector('d')], $this->selectors());
    }

    public function test_find_by_user_returns_unexpired_tokens_most_recently_used_first(): void {
        $this->store->insert($this->token('old', 1, lastUsedAt: self::NOW - 50, expiresAt: self::NOW + 10));
        $this->store->insert($this->token('new', 1, lastUsedAt: self::NOW - 5, expiresAt: self::NOW + 10));
        $this->store->insert($this->token('gone', 1, lastUsedAt: self::NOW - 1, expiresAt: self::NOW));
        $this->store->insert($this->token('other', 2, lastUsedAt: self::NOW, expiresAt: self::NOW + 10));

        $found = $this->store->findByUser(1, self::NOW);

        self::assertSame(
            [$this->selector('new'), $this->selector('old')],
            array_map(static fn (RememberToken $t): string => $t->selector, $found),
        );
    }

    public function test_purge_deletes_idle_expired_and_optionally_too_old_tokens(): void {
        $this->store->insert($this->token('idle', 1, expiresAt: self::NOW));
        $this->store->insert($this->token('fresh', 1, expiresAt: self::NOW + 1, createdAt: self::NOW - 10));
        $this->store->insert($this->token('ancient', 1, expiresAt: self::NOW + 1, createdAt: self::NOW - 1000));

        self::assertSame(1, $this->store->purge(self::NOW));
        self::assertSame([$this->selector('fresh'), $this->selector('ancient')], $this->selectors());
        self::assertSame(1, $this->store->purge(self::NOW, self::NOW - 1000));
        self::assertSame([$this->selector('fresh')], $this->selectors());
    }

    public function test_the_table_name_is_configurable(): void {
        $this->connection->query('ALTER TABLE user_tokens RENAME TO device_logins');
        $store = new DatabaseRememberTokenStore('device_logins', $this->connection);

        $store->insert($this->token('a', 1));

        self::assertNotNull($store->find($this->selector('a')));
    }

    private function selector(string $seed): string {
        return substr(hash('sha256', 'selector-' . $seed), 0, 32);
    }

    private function hash(string $seed): string {
        return hash('sha256', $seed);
    }

    private function token(
        string $seed,
        int $userId,
        int $createdAt = self::NOW - 10,
        ?int $lastUsedAt = null,
        int $expiresAt = self::NOW + 1000,
        string $label = 'Test device',
    ): RememberToken {
        return new RememberToken(
            $userId,
            $this->selector($seed),
            $this->hash('validator-' . $seed),
            null,
            null,
            $createdAt,
            $lastUsedAt ?? $createdAt,
            $expiresAt,
            $label,
        );
    }
}
