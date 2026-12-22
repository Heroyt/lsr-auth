<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe;

/**
 * A remembered device for a "your devices" list. Carries no secret; {@see $selector} identifies the device for
 * {@see RememberMeService::revokeDevice()} and for comparison with {@see RememberMeService::selectorFromCookie()}.
 * Times are Unix timestamps.
 */
final readonly class RememberDevice
{
    /**
     * @param non-empty-string $selector
     */
    public function __construct(
        public string $selector,
        public string $label,
        public int $createdAt,
        public int $lastUsedAt,
        public int $expiresAt,
    ) {
    }
}
