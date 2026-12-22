<?php

declare(strict_types=1);

namespace TestCases\RememberMe;

use Closure;
use Lsr\Core\Auth\RememberMe\RememberToken;
use Lsr\Core\Auth\RememberMe\RememberTokenStore;

/**
 * Lets a test run "another worker" at the exact moment between a service's read and its compare-and-swap.
 */
final class InterleavingStore implements RememberTokenStore
{
    /** @var Closure(): void|null */
    public ?Closure $beforeRotate = null;

    public function __construct(private readonly RememberTokenStore $inner) {
    }

    public function insert(RememberToken $token): void {
        $this->inner->insert($token);
    }

    public function find(string $selector): ?RememberToken {
        return $this->inner->find($selector);
    }

    public function rotate(
        string $selector,
        string $expectedValidatorHash,
        string $newValidatorHash,
        int $now,
        int $newExpiresAt,
    ): bool {
        if ($this->beforeRotate !== null) {
            $hook = $this->beforeRotate;
            $this->beforeRotate = null;
            $hook();
        }
        return $this->inner->rotate($selector, $expectedValidatorHash, $newValidatorHash, $now, $newExpiresAt);
    }

    public function delete(string $selector, ?int $userId = null): bool {
        return $this->inner->delete($selector, $userId);
    }

    public function deleteAllForUser(int $userId, ?string $exceptSelector = null): int {
        return $this->inner->deleteAllForUser($userId, $exceptSelector);
    }

    public function findByUser(int $userId, int $now): array {
        return $this->inner->findByUser($userId, $now);
    }

    public function purge(int $now, ?int $createdBefore = null): int {
        return $this->inner->purge($now, $createdBefore);
    }
}
