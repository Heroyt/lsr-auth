<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe;

/**
 * Short, human device label ("Safari on macOS") from a User-Agent header. Deliberately coarse and nothing else
 * (no version, no IP address), so the stored label stays small and free of personal data.
 */
final class UserAgentLabel
{
    public const string UNKNOWN = 'Unknown device';

    /** Browsers by token, most specific first: Edge, Opera and Chrome all also say "Chrome" or "Safari". */
    private const array BROWSERS = [
        'Edg'            => 'Edge',
        'EdgA'           => 'Edge',
        'EdgiOS'         => 'Edge',
        'OPR'            => 'Opera',
        'Opera'          => 'Opera',
        'SamsungBrowser' => 'Samsung Internet',
        'Firefox'        => 'Firefox',
        'FxiOS'          => 'Firefox',
        'Chromium'       => 'Chromium',
        'Chrome'         => 'Chrome',
        'CriOS'          => 'Chrome',
        'Safari'         => 'Safari',
    ];

    /** Operating systems by token, most specific first: Android and iOS also contain "Linux"/"Mac OS X". */
    private const array SYSTEMS = [
        'Android'   => 'Android',
        'iPhone'    => 'iOS',
        'iPad'      => 'iPadOS',
        'CrOS'      => 'ChromeOS',
        'Windows'   => 'Windows',
        'Macintosh' => 'macOS',
        'Mac OS X'  => 'macOS',
        'Linux'     => 'Linux',
    ];

    public static function fromUserAgent(?string $userAgent): string {
        if ($userAgent === null || trim($userAgent) === '') {
            return self::UNKNOWN;
        }

        $browser = self::firstMatch($userAgent, self::BROWSERS);
        $system = self::firstMatch($userAgent, self::SYSTEMS);

        return match (true) {
            $browser !== null && $system !== null => $browser . ' on ' . $system,
            $browser !== null                     => $browser,
            $system !== null                      => $system,
            default                               => self::UNKNOWN,
        };
    }

    /**
     * @param array<string, string> $map
     */
    private static function firstMatch(string $userAgent, array $map): ?string {
        foreach ($map as $token => $label) {
            // Whole token, so "Edg" does not match "Edge-like" noise and "OPR" does not match "OPRAH".
            if (preg_match('/(?<![A-Za-z])' . preg_quote($token, '/') . '(?![A-Za-z])/', $userAgent) === 1) {
                return $label;
            }
        }
        return null;
    }
}
