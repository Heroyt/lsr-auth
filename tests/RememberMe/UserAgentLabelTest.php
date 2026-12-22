<?php

declare(strict_types=1);

namespace TestCases\RememberMe;

use Lsr\Core\Auth\RememberMe\UserAgentLabel;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UserAgentLabelTest extends TestCase
{
    #[DataProvider('userAgents')]
    public function test_label_is_browser_and_system_only(?string $userAgent, string $expected): void {
        self::assertSame($expected, UserAgentLabel::fromUserAgent($userAgent));
    }

    /**
     * @return array<string, array{string|null, string}>
     */
    public static function userAgents(): array {
        return [
            'safari macos'      => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15', 'Safari on macOS'],
            'chrome windows'    => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 'Chrome on Windows'],
            'edge windows'      => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 'Edge on Windows'],
            'opera'             => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0', 'Opera on Windows'],
            'firefox linux'     => ['Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0', 'Firefox on Linux'],
            'chrome android'    => ['Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 'Chrome on Android'],
            'samsung browser'   => ['Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36', 'Samsung Internet on Android'],
            'safari iphone'     => ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1', 'Safari on iOS'],
            'chrome iphone'     => ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0.6099.119 Mobile/15E148 Safari/604.1', 'Chrome on iOS'],
            'firefox ipad'      => ['Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/120.0 Mobile/15E148 Safari/605.1.15', 'Firefox on iPadOS'],
            'chromeos'          => ['Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 'Chrome on ChromeOS'],
            'browser only'      => ['curl/8.4.0 Firefox/1', 'Firefox'],
            'system only'       => ['SomeApp (Windows NT 10.0)', 'Windows'],
            'unknown'           => ['curl/8.4.0', UserAgentLabel::UNKNOWN],
            'empty'             => ['', UserAgentLabel::UNKNOWN],
            'blank'             => ['   ', UserAgentLabel::UNKNOWN],
            'null'              => [null, UserAgentLabel::UNKNOWN],
        ];
    }

    public function test_label_never_exceeds_the_column_and_never_contains_the_raw_header(): void {
        $userAgent = str_repeat('x', 5000) . ' Firefox Linux 203.0.113.7';

        $label = UserAgentLabel::fromUserAgent($userAgent);

        self::assertSame('Firefox on Linux', $label);
        self::assertLessThanOrEqual(255, strlen($label));
    }
}
