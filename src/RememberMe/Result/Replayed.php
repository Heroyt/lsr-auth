<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe\Result;

/**
 * A known selector came with a validator that is neither the current one nor the previous one within the grace
 * window: the cookie was copied and replayed. Every token of the user is already revoked (and the event logged);
 * delete the cookie, do not sign in, and tell the user on the next login.
 */
final readonly class Replayed implements ConsumeResult
{
    /**
     * @param non-empty-string $selector
     * @param int              $revokedTokens How many tokens of the user were deleted
     */
    public function __construct(
        public int $userId,
        public string $selector,
        public int $revokedTokens,
    ) {
    }
}
