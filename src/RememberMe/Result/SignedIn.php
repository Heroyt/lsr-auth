<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe\Result;

/**
 * The cookie was valid; sign `$userId` in.
 *
 * `$cookieValue` is set only for the request that won the rotation: send it (with `Max-Age` up to
 * `$cookieExpiresAt`). It is null when the request carried the previous validator within the grace window; the
 * response of the winning request delivers the new cookie, so leave the browser's cookie alone.
 */
final readonly class SignedIn implements ConsumeResult
{
    /**
     * @param non-empty-string      $selector
     * @param non-empty-string|null $cookieValue     `selector:validator` to set, null in the grace case
     * @param int|null              $cookieExpiresAt Unix timestamp the new cookie lives until, null with no new cookie
     */
    public function __construct(
        public int $userId,
        public string $selector,
        public ?string $cookieValue,
        public ?int $cookieExpiresAt,
    ) {
    }
}
