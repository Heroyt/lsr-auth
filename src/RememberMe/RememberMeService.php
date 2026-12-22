<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe;

use Lsr\Core\Auth\Lifecycle\AuthLifecycleEvent;
use Lsr\Core\Auth\Lifecycle\AuthLifecycleHookInterface;
use Lsr\Core\Auth\RememberMe\Result\ConsumeResult;
use Lsr\Core\Auth\RememberMe\Result\Invalid;
use Lsr\Core\Auth\RememberMe\Result\IssuedToken;
use Lsr\Core\Auth\RememberMe\Result\Replayed;
use Lsr\Core\Auth\RememberMe\Result\SignedIn;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use SensitiveParameter;
use Throwable;

/**
 * Persistent login ("remember me") with split tokens.
 *
 * The cookie value is `selector:validator` (32 + 64 lowercase hex characters). The selector identifies a device for
 * life; only `sha256(validator)` is stored, so a copy of the table does not reveal usable cookies. Every use rotates
 * the validator through an atomic compare-and-swap in the {@see RememberTokenStore}; a presented validator that is
 * neither the current nor the just-replaced one (60 s grace) is a replay: every token of that user is revoked.
 *
 * The service is stateless and has no HTTP part: the caller reads, sets and deletes the cookie and signs the user
 * in. It is safe to share between requests and workers of a long-lived runtime.
 *
 * Off unless the application constructs and uses it; nothing else in this package depends on it.
 */
final class RememberMeService
{
    /** Cookie value: selector, colon, validator */
    private const string COOKIE_PATTERN = '/\A([0-9a-f]{32}):([0-9a-f]{64})\z/';

    private readonly LoggerInterface $logger;

    public function __construct(
        private readonly RememberTokenStore $store,
        private readonly RememberMeConfig $config = new RememberMeConfig(),
        ?LoggerInterface $logger = null,
        private readonly ?ClockInterface $clock = null,
        private readonly ?AuthLifecycleHookInterface $lifecycleHook = null,
    ) {
        $this->logger = $logger ?? new NullLogger();
    }

    /**
     * The selector of a `rememberme` cookie value, or null if it is not well formed. Compare it with
     * {@see RememberDevice::$selector} to mark the current device in a list.
     *
     * @return non-empty-string|null
     */
    public static function selectorFromCookie(?string $cookieValue): ?string {
        if ($cookieValue === null || preg_match(self::COOKIE_PATTERN, $cookieValue, $matches) !== 1) {
            return null;
        }
        return $matches[1];
    }

    /**
     * Starts a persistent login for a user (after a successful sign-in with "remember me" ticked).
     *
     * @param string|null $userAgent The User-Agent header; only a coarse label ("Safari on macOS") is stored, never
     *                               the header itself and never an IP address.
     */
    public function issue(int $userId, ?string $userAgent = null): IssuedToken {
        $startedAt = hrtime(true);
        $outcome = AuthLifecycleEvent::ERROR;
        $errorType = null;

        try {
            $now = $this->now();
            $selector = bin2hex(random_bytes(16));
            $validator = bin2hex(random_bytes(32));
            $expiresAt = $now + $this->config->idleLifetime;

            $this->store->insert(
                new RememberToken(
                    $userId,
                    $selector,
                    self::hash($validator),
                    null,
                    null,
                    $now,
                    $now,
                    $expiresAt,
                    UserAgentLabel::fromUserAgent($userAgent),
                ),
            );
            $outcome = AuthLifecycleEvent::SUCCESS;
            return new IssuedToken($selector, $selector . ':' . $validator, $expiresAt);
        } catch (Throwable $exception) {
            $errorType = $exception::class;
            throw $exception;
        } finally {
            $this->record(AuthLifecycleEvent::REMEMBER_ISSUE, $outcome, $startedAt, $errorType);
        }
    }

    /**
     * Checks the cookie of a request that has no signed-in user.
     *
     * @param string               $cookieValue The raw `rememberme` cookie
     * @param array<string, mixed> $logContext  Extra PSR-3 context for the replay warning (e.g. the request's IP
     *                                          address, which this package never stores)
     */
    public function consume(#[SensitiveParameter] string $cookieValue, array $logContext = []): ConsumeResult {
        $startedAt = hrtime(true);
        $outcome = AuthLifecycleEvent::ERROR;
        $errorType = null;

        try {
            $result = $this->doConsume($cookieValue, $logContext);
            $outcome = match (true) {
                $result instanceof SignedIn => $result->cookieValue !== null
                    ? AuthLifecycleEvent::ROTATED
                    : AuthLifecycleEvent::GRACE,
                $result instanceof Replayed => AuthLifecycleEvent::REPLAYED,
                $result instanceof Invalid  => $result->reason === Invalid::EXPIRED
                    ? AuthLifecycleEvent::EXPIRED
                    : AuthLifecycleEvent::INVALID,
                default                     => AuthLifecycleEvent::ERROR,
            };
            return $result;
        } catch (Throwable $exception) {
            $errorType = $exception::class;
            throw $exception;
        } finally {
            $this->record(AuthLifecycleEvent::REMEMBER_CONSUME, $outcome, $startedAt, $errorType);
        }
    }

    /**
     * Ends the persistent login of the presented cookie (logout of this device). Only a cookie whose validator is
     * the current one or the one just replaced deletes the token; a cookie that merely names a selector does not.
     *
     * @return bool True if a token was deleted. Delete the cookie either way.
     */
    public function revoke(#[SensitiveParameter] string $cookieValue): bool {
        if (preg_match(self::COOKIE_PATTERN, $cookieValue, $matches) !== 1) {
            return false;
        }
        [, $selector, $validator] = $matches;
        $token = $this->store->find($selector);
        if ($token === null) {
            return false;
        }
        $hash = self::hash($validator);
        $matchesCurrent = hash_equals($token->validatorHash, $hash);
        $matchesPrevious = $token->prevValidatorHash !== null && hash_equals($token->prevValidatorHash, $hash);
        if ( ! $matchesCurrent && ! $matchesPrevious) {
            return false;
        }

        return $this->recorded(AuthLifecycleEvent::REMEMBER_REVOKE, fn () => $this->store->delete($selector, $token->userId));
    }

    /**
     * Revokes one device of a user from a device list.
     *
     * @param non-empty-string $selector {@see RememberDevice::$selector}
     *
     * @return bool False if the user has no such device
     */
    public function revokeDevice(int $userId, string $selector): bool {
        return $this->recorded(AuthLifecycleEvent::REMEMBER_REVOKE, fn () => $this->store->delete($selector, $userId));
    }

    /**
     * Revokes every device of a user: "log out everywhere", password change, password reset.
     *
     * @param non-empty-string|null $exceptSelector Keep this device ({@see selectorFromCookie()}), e.g. the one that
     *                                              just changed the password
     *
     * @return int Number of revoked devices
     */
    public function revokeAll(int $userId, ?string $exceptSelector = null): int {
        return $this->recorded(
            AuthLifecycleEvent::REMEMBER_REVOKE,
            fn () => $this->store->deleteAllForUser($userId, $exceptSelector),
        );
    }

    /**
     * Devices of a user that are still remembered, most recently used first.
     *
     * @return list<RememberDevice>
     */
    public function devices(int $userId): array {
        $now = $this->now();
        $absoluteLimit = $now - $this->config->absoluteLifetime;
        $devices = [];
        foreach ($this->store->findByUser($userId, $now) as $token) {
            if ($token->createdAt <= $absoluteLimit) {
                continue;
            }
            $devices[] = new RememberDevice(
                $token->selector,
                $token->label,
                $token->createdAt,
                $token->lastUsedAt,
                $token->expiresAt,
            );
        }
        return $devices;
    }

    /**
     * Deletes expired tokens (idle or absolute lifetime over). Run it from a scheduled job, daily is plenty.
     *
     * @return int Number of deleted tokens
     */
    public function purgeExpired(): int {
        $now = $this->now();
        return $this->store->purge($now, $now - $this->config->absoluteLifetime);
    }

    /**
     * @param array<string, mixed> $logContext
     */
    private function doConsume(string $cookieValue, array $logContext): ConsumeResult {
        if (preg_match(self::COOKIE_PATTERN, $cookieValue, $matches) !== 1) {
            return new Invalid(Invalid::MALFORMED);
        }
        [, $selector, $validator] = $matches;

        $token = $this->store->find($selector);
        if ($token === null) {
            return new Invalid(Invalid::UNKNOWN);
        }

        $now = $this->now();
        if ($this->isExpired($token, $now)) {
            $this->store->delete($selector);
            return new Invalid(Invalid::EXPIRED);
        }

        $hash = self::hash($validator);
        if (hash_equals($token->validatorHash, $hash)) {
            $newValidator = bin2hex(random_bytes(32));
            $newExpiresAt = $this->expiryAfterUse($token, $now);
            if ($this->store->rotate($selector, $hash, self::hash($newValidator), $now, $newExpiresAt)) {
                return new SignedIn($token->userId, $selector, $selector . ':' . $newValidator, $newExpiresAt);
            }

            // Another request with the same cookie rotated first (parallel requests, maybe another worker); this one
            // now holds what became the previous validator. Judge it against the row as it is now.
            $token = $this->store->find($selector);
            if ($token === null) {
                return new Invalid(Invalid::UNKNOWN);
            }
        }

        if ($this->isWithinGrace($token, $hash, $now)) {
            return new SignedIn($token->userId, $selector, null, null);
        }

        $revoked = $this->store->deleteAllForUser($token->userId);
        $this->logger->warning(
            'Remember-me token replayed, all remembered devices of the user were revoked.',
            [...$logContext, 'user' => $token->userId, 'selector' => $selector, 'revoked' => $revoked],
        );
        return new Replayed($token->userId, $selector, $revoked);
    }

    private function isExpired(RememberToken $token, int $now): bool {
        return $token->expiresAt <= $now || $token->createdAt + $this->config->absoluteLifetime <= $now;
    }

    /** Idle lifetime from now, but never beyond the absolute lifetime counted from creation. */
    private function expiryAfterUse(RememberToken $token, int $now): int {
        return min($now + $this->config->idleLifetime, $token->createdAt + $this->config->absoluteLifetime);
    }

    private function isWithinGrace(RememberToken $token, string $hash, int $now): bool {
        return $token->prevValidatorHash !== null
            && $token->rotatedAt !== null
            && $now - $token->rotatedAt <= $this->config->graceSeconds
            && hash_equals($token->prevValidatorHash, $hash);
    }

    /**
     * @template T of bool|int
     * @param callable(): T $callback
     * @return T
     */
    private function recorded(string $operation, callable $callback): bool|int {
        $startedAt = hrtime(true);
        $outcome = AuthLifecycleEvent::ERROR;
        $errorType = null;
        try {
            $result = $callback();
            $outcome = AuthLifecycleEvent::SUCCESS;
            return $result;
        } catch (Throwable $exception) {
            $errorType = $exception::class;
            throw $exception;
        } finally {
            $this->record($operation, $outcome, $startedAt, $errorType);
        }
    }

    private function record(string $operation, string $outcome, int $startedAt, ?string $errorType): void {
        if ($this->lifecycleHook === null) {
            return;
        }
        try {
            $this->lifecycleHook->record(
                new AuthLifecycleEvent($operation, $outcome, (hrtime(true) - $startedAt) / 1_000_000_000, $errorType),
            );
        } catch (Throwable) {
            // Lifecycle hooks must never affect authentication.
        }
    }

    private function now(): int {
        return $this->clock?->now()->getTimestamp() ?? time();
    }

    private static function hash(string $validator): string {
        return hash('sha256', $validator);
    }
}
