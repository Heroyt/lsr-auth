<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe\Result;

/**
 * A freshly issued remember-me token: set `$cookieValue` as the cookie, living until `$expiresAt`.
 */
final readonly class IssuedToken
{
    /**
     * @param non-empty-string $selector
     * @param non-empty-string $cookieValue `selector:validator`
     * @param int              $expiresAt   Unix timestamp
     */
    public function __construct(
        public string $selector,
        public string $cookieValue,
        public int $expiresAt,
    ) {
    }
}
