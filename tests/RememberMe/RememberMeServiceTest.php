<?php

declare(strict_types=1);

namespace TestCases\RememberMe;

use InvalidArgumentException;
use Lsr\Core\Auth\Lifecycle\AuthLifecycleEvent;
use Lsr\Core\Auth\RememberMe\RememberMeConfig;
use Lsr\Core\Auth\RememberMe\RememberMeService;
use Lsr\Core\Auth\RememberMe\Result\Invalid;
use Lsr\Core\Auth\RememberMe\Result\Replayed;
use Lsr\Core\Auth\RememberMe\Result\SignedIn;
use PHPUnit\Framework\Attributes\DataProvider;
use TestCases\RecordingAuthLifecycleHook;

final class RememberMeServiceTest extends TokenTableTestCase
{
    private const int DAY = 86_400;

    private MutableClock $clock;
    private CollectingLogger $logger;
    private RecordingAuthLifecycleHook $hook;
    private InterleavingStore $interleaving;
    private RememberMeService $service;

    protected function setUp(): void {
        parent::setUp();
        $this->clock = new MutableClock();
        $this->logger = new CollectingLogger();
        $this->hook = new RecordingAuthLifecycleHook();
        $this->interleaving = new InterleavingStore($this->store);
        $this->service = new RememberMeService(
            $this->interleaving,
            new RememberMeConfig(),
            $this->logger,
            $this->clock,
            $this->hook,
        );
    }

    // issue

    public function test_issue_stores_only_the_hash_of_the_validator_and_a_coarse_label(): void {
        $issued = $this->service->issue(
            5,
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
        );

        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}:[0-9a-f]{64}\z/', $issued->cookieValue);
        [$selector, $validator] = explode(':', $issued->cookieValue);
        self::assertSame($selector, $issued->selector);
        self::assertSame($this->clock->timestamp + 30 * self::DAY, $issued->expiresAt);

        $stored = $this->store->find($selector);
        self::assertNotNull($stored);
        self::assertSame(5, $stored->userId);
        self::assertSame(hash('sha256', $validator), $stored->validatorHash);
        self::assertNull($stored->prevValidatorHash);
        self::assertSame('Safari on macOS', $stored->label);
        self::assertSame($issued->expiresAt, $stored->expiresAt);
        $raw = json_encode($this->connection->query('SELECT * FROM user_tokens')->fetchAll(), JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($validator, $raw);
        self::assertStringNotContainsString('AppleWebKit', $raw);
    }

    public function test_every_issue_gets_a_new_selector_and_validator(): void {
        $a = $this->service->issue(1);
        $b = $this->service->issue(1);

        self::assertNotSame($a->selector, $b->selector);
        self::assertNotSame($a->cookieValue, $b->cookieValue);
        self::assertCount(2, $this->selectors());
    }

    // consume: rotation and grace

    public function test_consume_rotates_the_validator_and_slides_the_expiry(): void {
        $issued = $this->service->issue(5, 'Firefox');
        $this->clock->advance(10 * self::DAY);

        $result = $this->service->consume($issued->cookieValue);

        self::assertInstanceOf(SignedIn::class, $result);
        self::assertSame(5, $result->userId);
        self::assertSame($issued->selector, $result->selector);
        self::assertNotNull($result->cookieValue);
        self::assertNotSame($issued->cookieValue, $result->cookieValue);
        self::assertStringStartsWith($issued->selector . ':', $result->cookieValue);
        self::assertSame($this->clock->timestamp + 30 * self::DAY, $result->cookieExpiresAt);

        $stored = $this->store->find($issued->selector);
        self::assertNotNull($stored);
        self::assertSame(hash('sha256', explode(':', $result->cookieValue)[1]), $stored->validatorHash);
        self::assertSame(hash('sha256', explode(':', $issued->cookieValue)[1]), $stored->prevValidatorHash);
        self::assertSame($this->clock->timestamp, $stored->rotatedAt);
        self::assertSame($this->clock->timestamp, $stored->lastUsedAt);
        self::assertSame($result->cookieExpiresAt, $stored->expiresAt);
    }

    public function test_the_new_cookie_keeps_working_and_rotates_again(): void {
        $issued = $this->service->issue(5);
        $first = $this->service->consume($issued->cookieValue);
        self::assertInstanceOf(SignedIn::class, $first);
        self::assertNotNull($first->cookieValue);
        $this->clock->advance(3600);

        $second = $this->service->consume($first->cookieValue);

        self::assertInstanceOf(SignedIn::class, $second);
        self::assertNotNull($second->cookieValue);
        self::assertNotSame($first->cookieValue, $second->cookieValue);
        self::assertSame([$issued->selector], $this->selectors());
    }

    public function test_previous_validator_signs_in_within_the_grace_window_without_a_new_cookie(): void {
        $issued = $this->service->issue(5);
        $winner = $this->service->consume($issued->cookieValue);
        self::assertInstanceOf(SignedIn::class, $winner);
        $this->clock->advance(60);

        $parallel = $this->service->consume($issued->cookieValue);

        self::assertInstanceOf(SignedIn::class, $parallel);
        self::assertSame(5, $parallel->userId);
        self::assertNull($parallel->cookieValue);
        self::assertNull($parallel->cookieExpiresAt);
        // The winner's cookie was not disturbed.
        $stored = $this->store->find($issued->selector);
        self::assertNotNull($stored);
        self::assertSame(hash('sha256', explode(':', (string) $winner->cookieValue)[1]), $stored->validatorHash);
        self::assertSame([], $this->logger->records);
    }

    public function test_previous_validator_after_the_grace_window_is_a_replay(): void {
        $issued = $this->service->issue(5);
        $this->service->consume($issued->cookieValue);
        $this->clock->advance(61);

        $result = $this->service->consume($issued->cookieValue);

        self::assertInstanceOf(Replayed::class, $result);
    }

    public function test_grace_window_is_configurable(): void {
        $service = new RememberMeService(
            $this->store,
            new RememberMeConfig(graceSeconds: 5),
            $this->logger,
            $this->clock,
        );
        $issued = $service->issue(5);
        $service->consume($issued->cookieValue);
        $this->clock->advance(6);

        self::assertInstanceOf(Replayed::class, $service->consume($issued->cookieValue));
    }

    public function test_only_one_of_two_parallel_requests_with_the_same_cookie_gets_the_new_cookie(): void {
        $issued = $this->service->issue(5);
        $otherWorker = new RememberMeService($this->store, new RememberMeConfig(), $this->logger, $this->clock);
        /** @var SignedIn|null $other */
        $other = null;
        // Worker B reads and rotates after worker A has read the row but before A's compare-and-swap.
        $this->interleaving->beforeRotate = function () use ($otherWorker, $issued, &$other): void {
            $other = $otherWorker->consume($issued->cookieValue);
        };

        $mine = $this->service->consume($issued->cookieValue);

        self::assertInstanceOf(SignedIn::class, $other);
        self::assertNotNull($other->cookieValue, 'The worker that rotated first delivers the new cookie.');
        self::assertInstanceOf(SignedIn::class, $mine);
        self::assertNull($mine->cookieValue, 'The loser is signed in by the grace window and sets no cookie.');
        self::assertSame([], $this->logger->records, 'A lost race is not theft.');
        self::assertSame([$issued->selector], $this->selectors());
        // The winner's cookie is the one in force.
        self::assertInstanceOf(SignedIn::class, $this->service->consume($other->cookieValue));
    }

    // consume: theft

    public function test_replayed_cookie_revokes_all_tokens_of_that_user_and_logs_a_warning_without_secrets(): void {
        $laptop = $this->service->issue(5, 'Firefox on Windows');
        $phone = $this->service->issue(5, 'Android');
        $stranger = $this->service->issue(6);
        $legit = $this->service->consume($laptop->cookieValue);
        self::assertInstanceOf(SignedIn::class, $legit);
        self::assertNotNull($legit->cookieValue);
        $this->clock->advance(3600);

        $result = $this->service->consume($laptop->cookieValue, ['ip' => '203.0.113.7']);

        self::assertInstanceOf(Replayed::class, $result);
        self::assertSame(5, $result->userId);
        self::assertSame($laptop->selector, $result->selector);
        self::assertSame(2, $result->revokedTokens);
        self::assertSame([$stranger->selector], $this->selectors());
        self::assertNull($this->store->find($phone->selector));
        self::assertInstanceOf(Invalid::class, $this->service->consume($legit->cookieValue));

        self::assertCount(1, $this->logger->records);
        $record = $this->logger->records[0];
        self::assertSame('warning', $record['level']);
        self::assertSame(
            ['ip' => '203.0.113.7', 'user' => 5, 'selector' => $laptop->selector, 'revoked' => 2],
            $record['context'],
        );
        $logged = json_encode($this->logger->records, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString(explode(':', $laptop->cookieValue)[1], $logged);
        self::assertStringNotContainsString(explode(':', (string) $legit->cookieValue)[1], $logged);
    }

    public function test_wrong_validator_for_a_known_selector_is_a_replay_even_before_any_rotation(): void {
        $issued = $this->service->issue(5);
        $other = $this->service->issue(5);
        $forged = $issued->selector . ':' . str_repeat('a', 64);

        $result = $this->service->consume($forged);

        self::assertInstanceOf(Replayed::class, $result);
        self::assertSame([], $this->selectors());
        self::assertNull($this->store->find($other->selector));
    }

    // consume: invalid

    #[DataProvider('malformedCookies')]
    public function test_malformed_cookie_is_invalid_and_revokes_nothing(string $cookie): void {
        $issued = $this->service->issue(5);

        $result = $this->service->consume($cookie);

        self::assertEquals(new Invalid(Invalid::MALFORMED), $result);
        self::assertSame([$issued->selector], $this->selectors());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function malformedCookies(): array {
        $selector = str_repeat('a', 32);
        $validator = str_repeat('b', 64);
        return [
            'empty'               => [''],
            'no colon'            => [$selector . $validator],
            'short validator'     => [$selector . ':' . substr($validator, 1)],
            'long selector'       => [$selector . 'a:' . $validator],
            'uppercase hex'       => [strtoupper($selector) . ':' . $validator],
            'trailing newline'    => [$selector . ':' . $validator . "\n"],
            'extra segment'       => [$selector . ':' . $validator . ':x'],
            'non hex'             => [str_repeat('g', 32) . ':' . $validator],
        ];
    }

    public function test_unknown_selector_is_invalid_and_revokes_nothing(): void {
        $issued = $this->service->issue(5);

        $result = $this->service->consume(str_repeat('c', 32) . ':' . str_repeat('d', 64));

        self::assertEquals(new Invalid(Invalid::UNKNOWN), $result);
        self::assertSame([$issued->selector], $this->selectors());
        self::assertSame([], $this->logger->records);
    }

    // lifetimes

    public function test_token_is_valid_until_the_idle_lifetime_ends_and_then_its_row_is_deleted(): void {
        $stillValid = $this->service->issue(5);
        $expiring = $this->service->issue(6);
        $this->clock->advance(30 * self::DAY - 1);
        self::assertInstanceOf(SignedIn::class, $this->service->consume($stillValid->cookieValue));
        $this->clock->advance(1);

        $result = $this->service->consume($expiring->cookieValue);

        self::assertEquals(new Invalid(Invalid::EXPIRED), $result);
        self::assertNull($this->store->find($expiring->selector));
    }

    public function test_expired_token_with_a_wrong_validator_is_not_a_replay(): void {
        $expired = $this->service->issue(5);
        $this->clock->advance(31 * self::DAY);
        $current = $this->service->issue(5);

        $result = $this->service->consume($expired->selector . ':' . str_repeat('e', 64));

        self::assertEquals(new Invalid(Invalid::EXPIRED), $result);
        self::assertNotNull($this->store->find($current->selector));
        self::assertSame([], $this->logger->records);
    }

    public function test_regular_use_keeps_the_token_alive_beyond_the_idle_lifetime(): void {
        $cookie = $this->service->issue(5)->cookieValue;

        foreach ([20, 20, 20, 20] as $days) {
            $this->clock->advance($days * self::DAY);
            $result = $this->service->consume($cookie);
            self::assertInstanceOf(SignedIn::class, $result, 'Used every 20 days it stays valid.');
            self::assertNotNull($result->cookieValue);
            $cookie = $result->cookieValue;
        }
    }

    public function test_absolute_lifetime_caps_the_expiry_and_ends_the_token_however_often_it_is_used(): void {
        $issued = $this->service->issue(5);
        $createdAt = $this->clock->timestamp;
        $cookie = $issued->cookieValue;

        // Day 20, 40, 60: every rotation slides the idle expiry.
        foreach ([20, 20, 20] as $days) {
            $this->clock->advance($days * self::DAY);
            $result = $this->service->consume($cookie);
            self::assertInstanceOf(SignedIn::class, $result);
            self::assertNotNull($result->cookieValue);
            $cookie = $result->cookieValue;
        }

        // Day 80: idle would reach day 110, the absolute cap is day 90.
        $this->clock->advance(20 * self::DAY);
        $result = $this->service->consume($cookie);
        self::assertInstanceOf(SignedIn::class, $result);
        self::assertSame($createdAt + 90 * self::DAY, $result->cookieExpiresAt);
        self::assertNotNull($result->cookieValue);
        $stored = $this->store->find($issued->selector);
        self::assertNotNull($stored);
        self::assertSame($createdAt + 90 * self::DAY, $stored->expiresAt);

        // Day 90: over, a normal login is needed.
        $this->clock->timestamp = $createdAt + 90 * self::DAY;
        self::assertEquals(new Invalid(Invalid::EXPIRED), $this->service->consume($result->cookieValue));
        self::assertNull($this->store->find($issued->selector));
    }

    public function test_absolute_lifetime_is_enforced_even_if_a_row_still_carries_a_later_expiry(): void {
        // E.g. the absolute lifetime was shortened in the configuration after the token was written.
        $issued = $this->service->issue(5);
        $this->clock->advance(40 * self::DAY - 1);
        $service = new RememberMeService(
            $this->store,
            new RememberMeConfig(idleLifetime: 30 * self::DAY, absoluteLifetime: 30 * self::DAY),
            $this->logger,
            $this->clock,
        );
        $this->store->rotate(
            $issued->selector,
            hash('sha256', explode(':', $issued->cookieValue)[1]),
            hash('sha256', 'x'),
            $this->clock->timestamp,
            $this->clock->timestamp + 30 * self::DAY,
        );

        self::assertEquals(
            new Invalid(Invalid::EXPIRED),
            $service->consume($issued->selector . ':' . str_repeat('f', 64)),
        );
    }

    // purge

    public function test_purge_deletes_idle_expired_and_absolutely_expired_tokens_only(): void {
        $idle = $this->service->issue(1);
        $this->clock->advance(31 * self::DAY);
        $old = $this->service->issue(1);
        $oldCookie = $old->cookieValue;
        // Keep $old alive by use until it is older than 90 days.
        foreach ([25, 25, 25] as $days) {
            $this->clock->advance($days * self::DAY);
            $result = $this->service->consume($oldCookie);
            self::assertInstanceOf(SignedIn::class, $result);
            self::assertNotNull($result->cookieValue);
            $oldCookie = $result->cookieValue;
        }
        $this->clock->advance(20 * self::DAY);
        $fresh = $this->service->issue(1);

        $deleted = $this->service->purgeExpired();

        self::assertSame(2, $deleted);
        self::assertSame([$fresh->selector], $this->selectors());
        self::assertNull($this->store->find($idle->selector));
    }

    // revoke

    public function test_revoke_deletes_the_token_of_the_presented_cookie_only(): void {
        $laptop = $this->service->issue(5);
        $phone = $this->service->issue(5);

        self::assertTrue($this->service->revoke($laptop->cookieValue));

        self::assertSame([$phone->selector], $this->selectors());
        self::assertFalse($this->service->revoke($laptop->cookieValue));
    }

    public function test_revoke_accepts_the_previous_validator_but_not_a_guessed_one(): void {
        $issued = $this->service->issue(5);
        $this->service->consume($issued->cookieValue);

        self::assertFalse($this->service->revoke($issued->selector . ':' . str_repeat('9', 64)));
        self::assertSame([$issued->selector], $this->selectors());
        self::assertFalse($this->service->revoke('garbage'));
        self::assertTrue($this->service->revoke($issued->cookieValue));
        self::assertSame([], $this->selectors());
        self::assertSame([], $this->logger->records, 'A wrong validator on logout is not reported as theft.');
    }

    public function test_revoke_device_requires_the_owner(): void {
        $mine = $this->service->issue(5);

        self::assertFalse($this->service->revokeDevice(6, $mine->selector));
        self::assertSame([$mine->selector], $this->selectors());
        self::assertTrue($this->service->revokeDevice(5, $mine->selector));
        self::assertSame([], $this->selectors());
    }

    public function test_revoke_all_logs_out_everywhere_and_can_keep_the_current_device(): void {
        $a = $this->service->issue(5);
        $b = $this->service->issue(5);
        $c = $this->service->issue(5);
        $other = $this->service->issue(6);

        self::assertSame(2, $this->service->revokeAll(5, $b->selector));
        self::assertSame([$b->selector, $other->selector], $this->selectors());
        self::assertSame(1, $this->service->revokeAll(5));
        self::assertSame([$other->selector], $this->selectors());
        self::assertNull($this->store->find($a->selector));
        self::assertNull($this->store->find($c->selector));
        self::assertInstanceOf(Invalid::class, $this->service->consume($a->cookieValue));
    }

    // devices

    public function test_devices_lists_unexpired_devices_with_labels_and_no_secrets(): void {
        $first = $this->service->issue(5, 'Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0');
        $this->clock->advance(100);
        $second = $this->service->issue(5, 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1');
        $this->service->issue(6);
        $this->clock->advance(100);
        $this->service->consume($first->cookieValue);

        $devices = $this->service->devices(5);

        self::assertSame([$first->selector, $second->selector], array_map(static fn ($d) => $d->selector, $devices));
        self::assertSame('Firefox on Linux', $devices[0]->label);
        self::assertSame('Safari on iOS', $devices[1]->label);
        self::assertSame($this->clock->timestamp, $devices[0]->lastUsedAt);
        self::assertSame($this->clock->timestamp - 200, $devices[0]->createdAt);
        self::assertSame($this->clock->timestamp + 30 * self::DAY, $devices[0]->expiresAt);
        self::assertSame($first->selector, RememberMeService::selectorFromCookie($first->cookieValue));
    }

    public function test_devices_hides_expired_ones(): void {
        $this->service->issue(5);
        $this->clock->advance(30 * self::DAY);
        $live = $this->service->issue(5);

        self::assertSame([$live->selector], array_map(static fn ($d) => $d->selector, $this->service->devices(5)));
    }

    public function test_selector_from_cookie_rejects_malformed_values(): void {
        self::assertNull(RememberMeService::selectorFromCookie(null));
        self::assertNull(RememberMeService::selectorFromCookie('abc:def'));
    }

    // config and lifecycle

    #[DataProvider('invalidConfigs')]
    public function test_config_rejects_unusable_values(int $idle, int $absolute, int $grace): void {
        $this->expectException(InvalidArgumentException::class);
        new RememberMeConfig($idle, $absolute, $grace);
    }

    /**
     * @return array<string, array{int, int, int}>
     */
    public static function invalidConfigs(): array {
        return [
            'zero idle'            => [0, 100, 60],
            'zero grace'           => [10, 100, 0],
            'absolute below idle'  => [100, 99, 60],
            'negative absolute'    => [10, -1, 60],
        ];
    }

    public function test_lifecycle_events_report_outcomes_without_secrets_and_hook_failures_are_ignored(): void {
        $issued = $this->service->issue(5);
        $first = $this->service->consume($issued->cookieValue);
        self::assertInstanceOf(SignedIn::class, $first);
        $this->service->consume($issued->cookieValue); // grace
        $this->clock->advance(120);
        $this->service->consume($issued->cookieValue); // replay
        $this->service->consume('nonsense');
        $this->service->revokeAll(5);

        self::assertSame(
            [
                [AuthLifecycleEvent::REMEMBER_ISSUE, AuthLifecycleEvent::SUCCESS],
                [AuthLifecycleEvent::REMEMBER_CONSUME, AuthLifecycleEvent::ROTATED],
                [AuthLifecycleEvent::REMEMBER_CONSUME, AuthLifecycleEvent::GRACE],
                [AuthLifecycleEvent::REMEMBER_CONSUME, AuthLifecycleEvent::REPLAYED],
                [AuthLifecycleEvent::REMEMBER_CONSUME, AuthLifecycleEvent::INVALID],
                [AuthLifecycleEvent::REMEMBER_REVOKE, AuthLifecycleEvent::SUCCESS],
            ],
            array_map(static fn (AuthLifecycleEvent $e): array => [$e->operation, $e->outcome], $this->hook->events),
        );

        $this->hook->fail = true;
        self::assertSame(0, $this->service->revokeAll(5));
    }
}
