<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\Lifecycle;

final readonly class AuthLifecycleEvent
{
    public const string LOGIN = 'login';
    public const string REGISTER = 'register';
    public const string LOGOUT = 'logout';
    /** Remember-me token issued ({@see SUCCESS}) */
    public const string REMEMBER_ISSUE = 'remember_issue';
    /** Remember-me cookie presented: outcome {@see ROTATED}, {@see GRACE}, {@see REPLAYED}, {@see EXPIRED} or {@see INVALID} */
    public const string REMEMBER_CONSUME = 'remember_consume';
    /** Remember-me tokens revoked ({@see SUCCESS}) */
    public const string REMEMBER_REVOKE = 'remember_revoke';

    public const string SUCCESS = 'success';
    public const string INVALID_CREDENTIALS = 'invalid_credentials';
    public const string DUPLICATE = 'duplicate';
    public const string INVALID = 'invalid';
    public const string FAILED = 'failed';
    public const string ERROR = 'error';
    public const string ROTATED = 'rotated';
    public const string GRACE = 'grace';
    public const string REPLAYED = 'replayed';
    public const string EXPIRED = 'expired';

    public function __construct(
        public string $operation,
        public string $outcome,
        public float $durationSeconds,
        public ?string $errorType = null,
    ) {
    }
}
