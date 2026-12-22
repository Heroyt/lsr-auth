<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe;

use InvalidArgumentException;

/**
 * Lifetimes of persistent-login tokens, in seconds.
 */
final readonly class RememberMeConfig
{
    public const int DAY = 86_400;

    /**
     * @param int $idleLifetime     A token not used for this long expires; every rotation slides it again (30 days).
     * @param int $absoluteLifetime A token never outlives this long since its creation, however often it is used (90 days).
     * @param int $graceSeconds     After a rotation the previous validator still signs in for this long, so parallel
     *                                       requests of one browser that carry the old cookie are not mistaken for theft.
     *
     * @throws InvalidArgumentException When a value is not positive or the absolute lifetime is shorter than the idle one.
     */
    public function __construct(
        public int $idleLifetime = 30 * self::DAY,
        public int $absoluteLifetime = 90 * self::DAY,
        public int $graceSeconds = 60,
    ) {
        if ($idleLifetime < 1 || $absoluteLifetime < 1 || $graceSeconds < 1) {
            throw new InvalidArgumentException('Remember-me lifetimes and the grace window must be positive.');
        }
        if ($absoluteLifetime < $idleLifetime) {
            throw new InvalidArgumentException('The absolute lifetime must not be shorter than the idle lifetime.');
        }
    }
}
