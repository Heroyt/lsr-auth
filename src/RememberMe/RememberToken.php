<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe;

/**
 * One persistent login (one device) as kept by a {@see RememberTokenStore}. Times are Unix timestamps.
 *
 * Holds only hashes of validators: the store (and a leak of it) never contains a usable cookie value.
 */
final readonly class RememberToken
{
    /**
     * @param int                $userId
     * @param non-empty-string   $selector          32 lowercase hex characters, unique, identifies the device for life
     * @param string             $validatorHash     sha256 (64 hex characters) of the current validator
     * @param string|null       $prevValidatorHash sha256 of the validator before the last rotation
     * @param int|null           $rotatedAt         When {@see $prevValidatorHash} was replaced; null before the first rotation
     * @param int                $createdAt
     * @param int                $lastUsedAt
     * @param int                $expiresAt         Idle expiry, already limited by the absolute lifetime at the time of writing
     * @param string             $label             Device label derived from the User-Agent; never an IP address
     */
    public function __construct(
        public int $userId,
        public string $selector,
        public string $validatorHash,
        public ?string $prevValidatorHash,
        public ?int $rotatedAt,
        public int $createdAt,
        public int $lastUsedAt,
        public int $expiresAt,
        public string $label,
    ) {
    }
}
