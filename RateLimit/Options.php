<?php

namespace Plugin\RateLimit;

use App\Service\SecurityService;
use PDO;

/** What the admin has set, kept as one row so that a request needs a single query for it. */
final class Options
{
    public const KEY = 'plugin_rate_limit_settings';
    public const GUARD = 'plugin_rate_limit_guard';
    public const TABLES = 'plugin_rate_limit_tables';
    private const GROUP = 'plugin_rate_limit';

    public const DEFAULTS = [
        'enabled' => 1,
        'guest_minute' => 60,
        'guest_hour' => 1000,
        'free_minute' => 120,
        'free_hour' => 3000,
        'paid_minute' => 240,
        'paid_hour' => 6000,
        'block_minutes' => 10,
        'message' => '',
        'guard' => 'auto',
        'guard_threshold' => 500,
        'guard_hold' => 30,
        'pass_hours' => 24,
        'pass_network' => 1,
        'robots' => 'verified',
        'robot_domains' => "googlebot.com\ngoogle.com\nsearch.msn.com\napplebot.apple.com\nyandex.com\nyandex.net\nyandex.ru\ncrawl.yahoo.net\nbaidu.com\nbaidu.jp\npetalsearch.com\nsogou.com\nuptimerobot.com",
        'allow_ips' => '',
        'skip_paths' => '/download/',
        'log_days' => 30,
    ];

    /** Lowest and highest value of the numbers. For the limits, 0 means no limit. */
    private const RANGES = [
        'guest_minute' => [0, 100000], 'guest_hour' => [0, 1000000],
        'free_minute' => [0, 100000], 'free_hour' => [0, 1000000],
        'paid_minute' => [0, 100000], 'paid_hour' => [0, 1000000],
        'block_minutes' => [0, 10080], 'guard_threshold' => [10, 10000000], 'guard_hold' => [1, 1440],
        'pass_hours' => [1, 720], 'log_days' => [0, 365],
    ];

    private const LABELS = [
        'guest_minute' => 'Guests, per minute', 'guest_hour' => 'Guests, per hour',
        'free_minute' => 'Free accounts, per minute', 'free_hour' => 'Free accounts, per hour',
        'paid_minute' => 'Paid accounts, per minute', 'paid_hour' => 'Paid accounts, per hour',
        'block_minutes' => 'Block for', 'guard_threshold' => 'Switch on after', 'guard_hold' => 'Keep it on for',
        'pass_hours' => 'Do not check again for', 'log_days' => 'Keep the log for',
    ];

    /** @var array<string, int|string> */
    private array $values;

    /** @var array<string, int|bool> */
    private array $guard;

    private int $tables;

    public function __construct(private readonly PDO $db)
    {
        $stmt = $db->prepare('SELECT setting_key, setting_value FROM settings WHERE setting_key IN (?, ?, ?)');
        $stmt->execute([self::KEY, self::GUARD, self::TABLES]);
        $rows = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);

        $values = json_decode((string) ($rows[self::KEY] ?? ''), true);
        $guard = json_decode((string) ($rows[self::GUARD] ?? ''), true);
        $this->values = array_intersect_key(is_array($values) ? $values : [], self::DEFAULTS) + self::DEFAULTS;
        $this->guard = is_array($guard) ? $guard : [];
        $this->tables = (int) ($rows[self::TABLES] ?? 0);
    }

    public function int(string $name): int
    {
        return (int) $this->values[$name];
    }

    public function bool(string $name): bool
    {
        return (bool) $this->values[$name];
    }

    public function text(string $name): string
    {
        return (string) $this->values[$name];
    }

    /** @return list<string> Without empty lines, and without what comes after a # */
    public function lines(string $name): array
    {
        return self::split($this->text($name));
    }

    public function tables(): int
    {
        return $this->tables;
    }

    /** @return array<string, int|bool> */
    public function guard(): array
    {
        return $this->guard;
    }

    /** @param array<string, int|bool> $state */
    public function saveGuard(array $state): void
    {
        $this->guard = $state;
        self::write($this->db, self::GUARD, json_encode($state));
    }

    /**
     * Checks and saves what the settings form sent.
     *
     * @param  array<string, mixed>  $input
     * @return list<string> What is wrong with it. Nothing is saved then
     */
    public function save(array $input): array
    {
        $new = [];
        $wrong = [];

        foreach (self::DEFAULTS as $name => $default) {
            $value = is_scalar($input[$name] ?? null) ? trim((string) $input[$name]) : '';

            if (isset(self::RANGES[$name])) {
                [$low, $high] = self::RANGES[$name];
                if (!ctype_digit($value) || strlen($value) > 9 || (int) $value < $low || (int) $value > $high) {
                    $wrong[] = '"' . self::LABELS[$name] . '" must be a whole number from ' . $low . ' to ' . $high . '.';
                    continue;
                }
                $new[$name] = (int) $value;
            } elseif (is_int($default)) {
                $new[$name] = $value === '1' ? 1 : 0;
            } else {
                $new[$name] = str_replace("\r\n", "\n", $value);
            }
        }

        $new['guard'] = in_array($new['guard'], ['off', 'auto', 'always'], true) ? $new['guard'] : 'auto';
        $new['robots'] = in_array($new['robots'], ['verified', 'all', 'none'], true) ? $new['robots'] : 'verified';
        $new['message'] = mb_substr($new['message'], 0, 500);

        foreach (self::split($new['allow_ips']) as $line) {
            if (!self::isRange($line)) {
                $wrong[] = '"' . $line . '" is not an IP address, or a range such as 203.0.113.0/24.';
            }
        }
        foreach (self::split($new['skip_paths']) as $line) {
            if (!str_starts_with($line, '/') || $line === '/') {
                $wrong[] = '"' . $line . '" must be the start of an address on your site, such as /download/.';
            }
        }
        foreach (self::split($new['robot_domains']) as $line) {
            if (!preg_match('/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i', $line)) {
                $wrong[] = '"' . $line . '" is not a domain.';
            }
        }

        $json = json_encode($new, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        if (strlen($json) > 60000) {
            $wrong[] = 'The lists are too long.';
        }

        if (!$wrong) {
            self::write($this->db, self::KEY, $json);
            $this->values = $new;
        }

        return $wrong;
    }

    public static function saveTables(PDO $db, int $version): void
    {
        self::write($db, self::TABLES, (string) $version);
    }

    public static function forget(PDO $db): void
    {
        $db->prepare('DELETE FROM settings WHERE setting_key IN (?, ?, ?)')->execute([self::KEY, self::GUARD, self::TABLES]);
    }

    /** One address, or a range written as 203.0.113.0/24 or 2001:db8::/48. */
    public static function isRange(string $line): bool
    {
        [$ip, $bits] = array_pad(explode('/', $line, 2), 2, null);

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        return $bits === null || (ctype_digit($bits) && strlen($bits) <= 3 && (int) $bits <= (str_contains($ip, ':') ? 128 : 32));
    }

    /** @param list<string> $ranges */
    public static function inRanges(string $ip, array $ranges): bool
    {
        foreach ($ranges as $range) {
            // one address is compared as bytes, because IPv6 can be written in more than one way
            if (self::isRange($range) && (str_contains($range, '/') ? SecurityService::ipInCidr($ip, $range) : inet_pton($ip) === inet_pton($range))) {
                return true;
            }
        }

        return false;
    }

    /** Not with Setting::set(), which refuses forms from a demo admin: this also runs for visitors. */
    private static function write(PDO $db, string $key, string $value): void
    {
        $db->prepare('INSERT INTO settings (setting_key, setting_value, setting_group) VALUES (?, ?, ?)
            ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)')->execute([$key, $value, self::GROUP]);
    }

    /** @return list<string> */
    private static function split(string $text): array
    {
        $lines = array_map(static fn (string $line): string => trim((string) preg_replace('/#.*$/', '', $line)), explode("\n", $text));

        return array_values(array_filter($lines, static fn (string $line): bool => $line !== ''));
    }
}
