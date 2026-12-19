<?php

namespace Plugin\RateLimit;

use App\Core\Auth;
use App\Core\Config;
use App\Service\EncryptionService;
use App\Service\SecurityService;
use PDO;

/**
 * Decides about one request: let it through, "slow down", or the browser check. In this order:
 *  1. Let through: staff, allowed addresses, skipped paths, and real search engines.
 *  2. Requests per minute and per hour, per account, or per address for guests.
 *  3. The browser check, for guests, while there is a flood.
 */
final class Limiter
{
    public const VERIFY = '/rate-limit/verify';

    /**
     * Never counted. Payment and delivery messages come from servers, the API has limits of its own, and a page with
     * files asks for many thumbnails at once. Browsers and robots fetch the rest by themselves.
     */
    private const ALWAYS = ['/payment/', '/api/', '/thumbnail/', '/upload/', '/assets/', '/themes/', '/.well-known/', '/robots.txt',
        '/sitemap', '/favicon', '/apple-touch-icon', '/manifest.json', '/sw.js', '/logout'];

    private readonly Guard $guard;

    private readonly string $ip;

    private readonly string $agent;

    private readonly string $path;

    public function __construct(private readonly PDO $db, private readonly Options $settings)
    {
        $this->guard = new Guard($db, $settings, fn (string $type, string $detail) => $this->log($type, $detail, false));
        $this->ip = SecurityService::getClientIp();
        $this->agent = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 500);
        $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
        $this->path = is_string($path) && $path !== '' ? $path : '/';
    }

    /** @return array<string, mixed>|null Nothing to let the request through, or the page to show instead */
    public function check(): ?array
    {
        if (random_int(1, 200) === 1) {
            Tables::cleanup($this->db, $this->settings);
        }

        if (Auth::isStaff() || self::proxyProblem() !== null || !filter_var($this->ip, FILTER_VALIDATE_IP)) {
            return null;
        }

        if ($this->path === self::VERIFY) {
            return $this->verify();
        }

        if ($this->isSkipped() || Options::inRanges($this->ip, $this->settings->lines('allow_ips')) || $this->isWelcomeRobot()) {
            return null;
        }

        $user = Auth::id();
        $visitor = $user !== null ? 'u' . $user : $this->address();

        if ($stopped = $this->blocked($visitor) ?? $this->count($visitor, $user)) {
            return $stopped;
        }

        return $user === null ? $this->guest() : null;
    }

    public function guard(): Guard
    {
        return $this->guard;
    }

    /**
     * Behind a proxy that Fyuhls does not know about, all visitors seem to have the same address, and would be blocked
     * together. The plugin then does nothing. Only looked at when the sender is a proxy: anyone can send these headers.
     */
    public static function proxyProblem(): ?string
    {
        $sender = SecurityService::normalizeIp((string) ($_SERVER['REMOTE_ADDR'] ?? ''));
        $forwarded = !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_X_FORWARDED_FOR']);

        if (!$forwarded || SecurityService::getClientIp() !== $sender) {
            return null;
        }

        $cloudflare = (new \ReflectionClass(SecurityService::class))->getConstant('CLOUDFLARE_TRUSTED_RANGES');

        if (is_array($cloudflare) && Options::inRanges($sender, $cloudflare)) {
            return 'cloudflare';
        }

        return filter_var($sender, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) ? null : 'proxy';
    }

    private function isSkipped(): bool
    {
        // the cron of Fyuhls and of other plugins runs on the command line, and never gets here
        foreach ([...self::ALWAYS, ...$this->settings->lines('skip_paths')] as $start) {
            if (str_starts_with(strtolower($this->path), strtolower($start))) {
                return true;
            }
        }

        // the upload itself, which the file manager sends in many parts
        return $this->path === '/upload' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';
    }

    private function isWelcomeRobot(): bool
    {
        $mode = $this->settings->text('robots');

        if ($mode === 'none' || !Robots::isRobot($this->agent)) {
            return false;
        }

        if ($mode === 'all') {
            return trim($this->agent) !== '';
        }

        return (new Robots($this->db, $this->settings))->isVerified($this->ip, $this->address(), function (string $host): void {
            if (Robots::isSearchEngine($this->agent)) {
                $this->log('fake_robot', 'Says it is ' . Robots::name($this->agent) . ', but the address belongs to ' . $host);
            }
        });
    }

    /** @return array<string, mixed>|null */
    private function blocked(string $visitor): ?array
    {
        $stmt = $this->db->prepare('SELECT expires_at FROM rate_limit_blocks WHERE visitor = ? AND expires_at > ?');
        $stmt->execute([$visitor, time()]);
        $until = $stmt->fetchColumn();

        return $until === false ? null : ['page' => 'slow', 'wait' => (int) $until - time(), 'blocked' => true];
    }

    /** @return array<string, mixed>|null */
    private function count(string $visitor, ?int $user): ?array
    {
        $level = $user === null ? 'guest' : $this->level($user);

        foreach (['minute' => ['m', 'n', 60], 'hour' => ['h', 'i', 3600]] as $name => [$period, $mark, $seconds]) {
            $limit = $this->settings->int($level . '_' . $name);

            if ($limit === 0) {
                continue;
            }

            $bucket = intdiv(time(), $seconds);
            // LAST_INSERT_ID(x) gives back the new count without a second query
            $this->db->prepare('INSERT INTO rate_limit_hits (visitor, period, bucket, hits) VALUES (?, ?, ?, LAST_INSERT_ID(1))
                ON DUPLICATE KEY UPDATE hits = LAST_INSERT_ID(hits + 1)')->execute([$visitor, $period, $bucket]);

            if ((int) $this->db->lastInsertId() <= $limit) {
                continue;
            }

            $minutes = $this->settings->int('block_minutes');
            $first = $this->db->prepare('INSERT IGNORE INTO rate_limit_hits (visitor, period, bucket, hits) VALUES (?, ?, ?, 0)');
            $first->execute([$visitor, $mark, $bucket]);

            if ($first->rowCount() > 0) {
                if ($minutes > 0) {
                    $this->db->prepare('INSERT INTO rate_limit_blocks (visitor, user_id, ip, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)
                        ON DUPLICATE KEY UPDATE user_id = VALUES(user_id), ip = VALUES(ip), reason = VALUES(reason), created_at = VALUES(created_at), expires_at = VALUES(expires_at)')
                        ->execute([$visitor, $user, EncryptionService::encrypt($this->ip), 'limit_' . $name, time(), time() + $minutes * 60]);
                }
                $this->log('limit_' . $name, 'More than ' . $limit . ($minutes > 0 ? ', blocked for ' . $minutes . ' min' : ''));
            }

            return ['page' => 'slow', 'wait' => $minutes > 0 ? $minutes * 60 : ($bucket + 1) * $seconds - time(), 'blocked' => $minutes > 0];
        }

        return null;
    }

    /** @return array<string, mixed>|null */
    private function guest(): ?array
    {
        $pass = $this->pass();

        if ($pass->isValid() || Robots::isPreview($this->agent)) {
            return null;
        }

        $robot = Robots::isRobot($this->agent);

        if ($this->guard->stops(!$robot)) {
            return ['page' => 'check', 'puzzle' => $pass->puzzle(), 'return' => $this->returnPath((string) ($_SERVER['REQUEST_URI'] ?? '/'))];
        }

        // No flood now: whoever is here already will not see the check when one starts.
        if (!$robot && $this->settings->text('guard') !== 'off') {
            $pass->give();
        }

        return null;
    }

    /** @return array<string, mixed> */
    private function verify(): array
    {
        $text = static fn (string $name): string => is_string($_GET[$name] ?? null) ? $_GET[$name] : '';
        $pass = $this->pass();

        if ($pass->isSolved($text('puzzle'), $text('answer'))) {
            $pass->give();
            $this->guard->solved();
        }

        return ['page' => 'return', 'to' => $this->returnPath($text('return'))];
    }

    /** Only ever to a page of this site. */
    private function returnPath(string $to): string
    {
        $fine = preg_match('#^/(?![/\\\\])[^\\\\\x00-\x20\x7F]*$#D', $to) === 1 && strlen($to) <= 2000 && !str_starts_with($to, self::VERIFY);

        return $fine ? $to : '/';
    }

    private function pass(): Pass
    {
        return new Pass($this->secret(), $this->settings->bool('pass_network') ? bin2hex($this->network(true)) : '', $this->settings->int('pass_hours'));
    }

    /** guest, free or paid. */
    private function level(int $user): string
    {
        $stmt = $this->db->prepare('SELECT p.level_type FROM packages p JOIN users u ON u.package_id = p.id WHERE u.id = ?');
        $stmt->execute([$user]);

        return in_array($stmt->fetchColumn(), ['paid', 'admin'], true) ? 'paid' : 'free';
    }

    /** The address as a keyed hash, so that the tables do not say who visited. */
    private function address(): string
    {
        return substr(hash_hmac('sha256', 'address|' . $this->network(false), $this->secret()), 0, 32);
    }

    /**
     * One home with IPv6 has a whole /64, so that counts as one visitor. A pass also works elsewhere in the same /24,
     * because phones change address while you use them.
     */
    private function network(bool $wide): string
    {
        $bytes = (string) inet_pton($this->ip);

        return strlen($bytes) === 16 ? substr($bytes, 0, 8) : substr($bytes, 0, $wide ? 3 : 4);
    }

    private function secret(): string
    {
        return hash('sha256', 'rate-limit|' . Config::get('app_key', '') . '|' . Config::get('security.encryption_key', ''));
    }

    public function log(string $type, string $detail, bool $who = true): void
    {
        if ($this->settings->int('log_days') === 0) {
            return;
        }

        $this->db->prepare('INSERT INTO rate_limit_log (created_at, type, user_id, ip, path, detail) VALUES (?, ?, ?, ?, ?, ?)')->execute([
            time(), $type, $who ? Auth::id() : null, $who ? EncryptionService::encrypt($this->ip) : null,
            // a file address can be private, so only its kind of page is kept
            $who ? mb_substr((string) (preg_match('#^/(?:file|folder|download|reset-password|verify-email|confirm-email-change)/#', $this->path, $kind) ? $kind[0] . '...' : $this->path), 0, 190) : '',
            mb_substr($detail, 0, 250),
        ]);
    }
}
