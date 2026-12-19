<?php

namespace Plugin\RateLimit;

use PDO;

/** Tells search engines, link previews and other robots apart, and finds out which search engines are real. */
final class Robots
{
    /**
     * They make the preview when somebody shares a link. They cannot run JavaScript, so they never get the browser
     * check. The request limits do count for them.
     */
    private const PREVIEWS = '/facebookexternalhit|facebookcatalog|twitterbot|discordbot|slackbot|slack-imgproxy|telegrambot|whatsapp|linkedinbot|pinterest|bluesky|cardyb|mastodon|redditbot|skypeuripreview/i';

    /** Their addresses always lead back to a known domain. When one does not, somebody only says it is them. */
    private const SEARCH = '/googlebot|adsbot-google|mediapartners-google|google-inspectiontool|googleother|storebot-google|bingbot|msnbot|bingpreview|yandex(?:bot|images|mobilebot|accessibilitybot)|baiduspider|applebot|sogou|petalbot|yahoo! slurp/i';

    private const OTHERS = '/bot\b|crawl|spider|slurp|archiver|uptimerobot|monitoring|curl\/|wget\/|python-|go-http-client|java\/|libwww|headless|scrapy|fetcher/i';

    /** @var callable(string): string|null Stand-ins for the name server, for the tests */
    public static $reverse = null;

    /** @var callable(string, bool): list<string>|null */
    public static $forward = null;

    public function __construct(private readonly PDO $db, private readonly Options $settings) {}

    public static function isPreview(string $agent): bool
    {
        return preg_match(self::PREVIEWS, $agent) === 1;
    }

    public static function isSearchEngine(string $agent): bool
    {
        return preg_match(self::SEARCH, $agent) === 1;
    }

    /** It says itself that it is a program. */
    public static function isRobot(string $agent): bool
    {
        return self::isSearchEngine($agent) || self::isPreview($agent) || preg_match(self::OTHERS, $agent) === 1;
    }

    public static function name(string $agent): string
    {
        return preg_match(self::SEARCH, $agent, $found) ? $found[0] : 'a robot';
    }

    /**
     * Looks up the name of the address, and whether that name leads back to the address. The answer is kept for a
     * week, so that each address is looked up once.
     *
     * @param  callable(string): void  $onFake  Gets the host name of an address that is not one of the robot domains
     */
    public function isVerified(string $ip, string $address, callable $onFake): bool
    {
        $stmt = $this->db->prepare('SELECT host, verified FROM rate_limit_robots WHERE address = ? AND expires_at > ?');
        $stmt->execute([$address, time()]);

        if ($known = $stmt->fetch(PDO::FETCH_ASSOC)) {
            return (bool) $known['verified'] && $this->isKnownHost($known['host']);
        }

        $host = strtolower(rtrim(self::$reverse ? (self::$reverse)($ip) : (string) @gethostbyaddr($ip), '.'));
        $named = $host !== '' && $host !== strtolower($ip);
        $matches = $named && $this->isKnownHost($host);
        $back = $matches ? $this->addresses($host, str_contains($ip, ':')) : [];
        $verified = $matches && in_array(@inet_pton($ip), array_map(static fn (string $a) => @inet_pton($a), $back), true);

        // A name server that does not answer looks the same as an address without a name. That proves nothing,
        // so it is tried again after an hour, and never called a fake.
        $unsure = !$verified && (!$named || ($matches && !$back));

        $this->db->prepare('INSERT INTO rate_limit_robots (address, host, verified, expires_at) VALUES (?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE host = VALUES(host), verified = VALUES(verified), expires_at = VALUES(expires_at)')
            ->execute([$address, substr($host, 0, 190), $verified ? 1 : 0, time() + ($unsure ? 3600 : 7 * 86400)]);

        if (!$verified && !$unsure) {
            $onFake($host);
        }

        return $verified;
    }

    private function isKnownHost(string $host): bool
    {
        foreach ($this->settings->lines('robot_domains') as $domain) {
            $domain = strtolower($domain);
            if ($host === $domain || str_ends_with($host, '.' . $domain)) {
                return true;
            }
        }

        return false;
    }

    /** @return list<string> */
    private function addresses(string $host, bool $six): array
    {
        if (self::$forward) {
            return (self::$forward)($host, $six);
        }

        return $six ? array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6') : (@gethostbynamel($host) ?: []);
    }
}
