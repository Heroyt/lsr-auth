<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe\Result;

/**
 * The cookie cannot sign anybody in: delete it so the lookup is not repeated on every request.
 */
final readonly class Invalid implements ConsumeResult
{
    /** Not `selector:validator` */
    public const string MALFORMED = 'malformed';
    /** No such token (revoked, purged or never issued) */
    public const string UNKNOWN = 'unknown';
    /** Idle or absolute lifetime is over; the row was deleted */
    public const string EXPIRED = 'expired';

    /**
     * @param self::MALFORMED|self::UNKNOWN|self::EXPIRED $reason
     */
    public function __construct(
        public string $reason,
    ) {
    }
}
