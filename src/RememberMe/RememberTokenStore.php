<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe;

/**
 * Persistence of remember-me tokens.
 *
 * The service keeps no state between calls: one service instance may serve every request of every worker of a
 * long-lived runtime, so correctness under concurrency rests on {@see rotate()} being one atomic
 * compare-and-swap in the shared store.
 */
interface RememberTokenStore
{
    /**
     * Stores a new token. The selector is unique: a duplicate selector must fail (throw), never overwrite.
     */
    public function insert(RememberToken $token): void;

    /**
     * @param non-empty-string $selector
     */
    public function find(string $selector): ?RememberToken;

    /**
     * Atomically replaces the current validator hash by a new one, but only while the stored current hash still
     * equals `$expectedValidatorHash`. On success the old hash becomes the previous one, `rotated_at` and
     * `last_used_at` become `$now` and the expiry becomes `$newExpiresAt`.
     *
     * Of any number of concurrent calls with the same expected hash exactly one returns true.
     *
     * @param non-empty-string $selector
     * @param string           $expectedValidatorHash sha256 hex
     * @param string           $newValidatorHash sha256 hex
     *
     * @return bool True if this call performed the swap
     */
    public function rotate(
        string $selector,
        string $expectedValidatorHash,
        string $newValidatorHash,
        int $now,
        int $newExpiresAt,
    ): bool;

    /**
     * @param non-empty-string $selector
     * @param int|null         $userId Delete only when the token belongs to this user
     *
     * @return bool True if a row was deleted
     */
    public function delete(string $selector, ?int $userId = null): bool;

    /**
     * Deletes every token of a user, optionally except one device.
     *
     * @param non-empty-string|null $exceptSelector
     *
     * @return int Number of deleted tokens
     */
    public function deleteAllForUser(int $userId, ?string $exceptSelector = null): int;

    /**
     * Tokens of a user that have not expired at `$now`, newest use first.
     *
     * @return list<RememberToken>
     */
    public function findByUser(int $userId, int $now): array;

    /**
     * Deletes tokens whose expiry is not after `$now`, and, when given, tokens created at or before `$createdBefore`.
     *
     * @return int Number of deleted tokens
     */
    public function purge(int $now, ?int $createdBefore = null): int;
}
