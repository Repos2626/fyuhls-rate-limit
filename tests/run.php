<?php

/**
 * Tests for the Rate limit plugin. They need a test copy of Fyuhls with the plugin installed, because they use its
 * database, and they change the settings, counters and log of the plugin. Never run them on a live site.
 *
 *     php tests/run.php /path/to/fyuhls --this-is-a-test-copy
 */

namespace Plugin\RateLimit {
    // The classes ask for the time without a backslash, so they get this clock.
    function time(): int
    {
        return $GLOBALS['clock'];
    }

    function setcookie(string $name, string $value, array $options): bool
    {
        $_COOKIE[$name] = $value;

        return true;
    }

    function random_int(int $low, int $high): int
    {
        return $high; // no cleaning up at a random moment
    }
}

namespace {
    use App\Core\Auth;
    use App\Core\Config;
    use App\Core\Database;
    use App\Model\Setting;
    use App\Service\ConfigPointerService;
    use App\Service\EncryptionService;
    use Plugin\RateLimit\Guard;
    use Plugin\RateLimit\Limiter;
    use Plugin\RateLimit\Options;
    use Plugin\RateLimit\Pass;
    use Plugin\RateLimit\Robots;
    use Plugin\RateLimit\Tables;

    if (PHP_SAPI !== 'cli' || ($argv[2] ?? '') !== '--this-is-a-test-copy' || !is_file(($argv[1] ?? '') . '/vendor/autoload.php')) {
        exit("php tests/run.php /path/to/fyuhls --this-is-a-test-copy\n");
    }

    define('BASE_PATH', realpath($argv[1]));
    ob_start();
    require BASE_PATH . '/vendor/autoload.php';
    Config::load(BASE_PATH . '/config/app.php');
    Config::loadArray(ConfigPointerService::loadLinkedConfigArray(BASE_PATH . '/config/database.php'));
    EncryptionService::setKey(Config::get('security.encryption_key', ''));
    session_save_path(sys_get_temp_dir());
    session_start();

    foreach (['Options', 'Tables', 'Robots', 'Pass', 'Guard', 'Limiter'] as $class) {
        require_once dirname(__DIR__) . '/RateLimit/' . $class . '.php';
    }

    const FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0';
    const GOOGLE = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    $clock = 1800000000;
    $db = Database::getInstance()->getConnection();
    $before = $db->query("SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE 'plugin\\_rate\\_limit\\_%' OR setting_key = 'trust_cloudflare'")->fetchAll(PDO::FETCH_KEY_PAIR);
    $failed = 0;
    $passed = 0;

    function same(mixed $wanted, mixed $got, string $what): void
    {
        global $failed, $passed;
        if ($wanted === $got) {
            $passed++;

            return;
        }
        $failed++;
        fwrite(STDERR, "FAILED: $what\n  wanted " . json_encode($wanted) . "\n  got    " . json_encode($got) . "\n");
    }

    /** @param array<string, int|string> $options */
    function fresh(array $options = []): void
    {
        global $db, $clock;
        $clock = intdiv($clock, 3600) * 3600 + 7200;
        foreach (array_keys(Tables::schema()) as $table) {
            $db->exec("DELETE FROM $table");
        }
        Options::forget($db);
        $wrong = (new Options($db))->save(array_map('strval', $options + Options::DEFAULTS));
        same([], $wrong, 'the settings of the test are fine');
        $_COOKIE = $_GET = $_SESSION = [];
        Auth::logout();
        session_start();
        Robots::$reverse = static fn (): string => '';
        Robots::$forward = static fn (): array => [];
    }

    /** One request. Gives the page that was shown instead, or null. */
    function visit(string $path = '/', string $ip = '198.51.100.7', string $agent = FIREFOX, array $server = [], bool $cookies = true): ?array
    {
        global $db;
        $_SERVER = ['REQUEST_URI' => $path, 'REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => $ip, 'HTTP_USER_AGENT' => $agent, 'HTTP_HOST' => 'files.test'] + $_SERVER;
        unset($_SERVER['HTTP_X_FORWARDED_FOR'], $_SERVER['HTTP_CF_CONNECTING_IP']);
        $_SERVER = $server + $_SERVER;
        parse_str((string) parse_url($path, PHP_URL_QUERY), $_GET);
        if (!$cookies) {
            unset($_COOKIE[Pass::COOKIE]);
        }

        return (new Limiter($db, new Options($db)))->check();
    }

    function page(?array $result): ?string
    {
        return $result['page'] ?? null;
    }

    /** @return list<string> */
    function logged(): array
    {
        global $db;

        return $db->query('SELECT type FROM rate_limit_log ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
    }

    function signIn(int $user): void
    {
        $_SESSION = ['user_id' => $user];
        (new ReflectionProperty(Auth::class, 'sessionUserMetaCache'))->setValue(null, null);
    }

    function solve(string $puzzle): string
    {
        for ($n = 0; Pass::zeroBits(hash('sha256', $puzzle . $n)) < Pass::BITS; $n++);

        return (string) $n;
    }

    // ---- the limits

    fresh(['guest_minute' => 5, 'guest_hour' => 12, 'block_minutes' => 0]);
    for ($i = 0; $i < 5; $i++) {
        same(null, visit('/faq'), 'under the limit');
    }
    $stopped = visit('/faq');
    same(['slow', 60, false], [$stopped['page'], $stopped['wait'], $stopped['blocked']], 'the sixth page in a minute is too many');
    same(null, visit('/faq', '198.51.100.8'), 'somebody else is not stopped');
    $clock += 60;
    for ($i = 0; $i < 5; $i++) {
        same(null, visit('/faq'), 'a new minute');
    }
    $clock += 60;
    visit('/faq');
    visit('/faq');
    same('slow', page(visit('/faq')), 'over the limit per hour');
    same(['limit_minute', 'limit_hour'], logged(), 'logged once each');

    fresh(['guest_minute' => 5, 'block_minutes' => 10]);
    for ($i = 0; $i < 8; $i++) {
        $stopped = visit('/faq');
    }
    same([600, true], [$stopped['wait'], $stopped['blocked']], 'blocked');
    $clock += 599;
    same('slow', page(visit('/faq')), 'still blocked');
    $clock += 2;
    same(null, visit('/faq'), 'free again');
    same(1, count(logged()), 'one line in the log');
    $row = $db->query('SELECT ip, path FROM rate_limit_log')->fetch(PDO::FETCH_ASSOC);
    same(['198.51.100.7', '/faq'], [EncryptionService::decrypt($row['ip']), $row['path']], 'the address can be read back');
    same(false, str_contains(json_encode($db->query('SELECT * FROM rate_limit_blocks')->fetchAll()) . $row['ip'], '198.51.100.7'), 'and is not stored as it is');

    fresh(['guest_minute' => 0, 'guest_hour' => 0]);
    for ($i = 0; $i < 70; $i++) {
        $stopped = visit('/faq');
    }
    same(null, $stopped, '0 is no limit');

    fresh(['guest_minute' => 2]);
    foreach (['2001:db8:1:2::1', '2001:db8:1:2::2', '2001:db8:1:2:3::4'] as $ip) {
        $stopped = visit('/faq', $ip);
    }
    same('slow', page($stopped), 'one IPv6 network is one visitor');
    same(null, visit('/faq', '2001:db8:1:3::1'), 'the next network is another');

    // ---- what is never limited

    fresh(['guest_minute' => 1, 'guard' => 'always', 'skip_paths' => "/download/\n/blog/ # news", 'allow_ips' => "203.0.113.0/24\n2001:db8::1 # ours"]);
    foreach (['/payment/callback/stripe', '/api/v1/files', '/api/callback/nginx-completed', '/thumbnail/abc', '/assets/css/style.css', '/robots.txt', '/sitemap.xml', '/download/abc/a.zip?token=1', '/Blog/one', '/upload/remote'] as $path) {
        visit($path);
        same(null, visit($path), $path . ' is never limited');
    }
    visit('/upload', '198.51.100.7', FIREFOX, ['REQUEST_METHOD' => 'POST']);
    same(null, visit('/upload', '198.51.100.7', FIREFOX, ['REQUEST_METHOD' => 'POST']), 'an upload is never limited');
    foreach (['203.0.113.200', '2001:0db8:0:0::1'] as $ip) {
        visit('/faq', $ip);
        same(null, visit('/faq', $ip), $ip . ' is on the list');
    }
    same('check', page(visit('/apidocs', '198.51.100.20')), 'a page that only looks like one of them is limited');
    same('check', page(visit('/api', '198.51.100.21')), 'the page about the API is a normal page');

    // ---- accounts

    $db->exec("DELETE FROM users WHERE public_id LIKE 'u\\_rltest%'");
    $users = [];
    foreach (['free' => 'user', 'paid' => 'user', 'mod' => 'moderator'] as $name => $role) {
        $package = $db->query("SELECT id FROM packages WHERE level_type = '" . ($name === 'paid' ? 'paid' : 'free') . "' LIMIT 1")->fetchColumn();
        $db->prepare("INSERT INTO users (public_id, username, email, username_lookup, email_lookup, password, role, package_id, status, email_verified) VALUES (?, ?, ?, ?, ?, 'x', ?, ?, 'active', 1)")
            ->execute(['u_rltest' . $name, $name, $name, 'rltest' . $name, 'rltest' . $name, $role, $package]);
        $users[$name] = (int) $db->lastInsertId();
    }

    fresh(['guest_minute' => 1, 'free_minute' => 3, 'paid_minute' => 6, 'guard' => 'always']);
    foreach (['free' => 3, 'paid' => 6] as $name => $limit) {
        signIn($users[$name]);
        for ($i = 0; $i < $limit; $i++) {
            same(null, visit('/', '198.51.100.' . $i), $name . ' account, page ' . ($i + 1));
        }
        same('slow', page(visit('/', '198.51.100.99')), $name . ' account over its limit, from any address');
    }
    signIn($users['mod']);
    for ($i = 0; $i < 10; $i++) {
        $stopped = visit('/');
    }
    same(null, $stopped, 'staff are never limited');
    $db->exec("DELETE FROM users WHERE public_id LIKE 'u\\_rltest%'");

    // ---- the browser check

    fresh(['guard_threshold' => 20, 'guard_hold' => 30]);
    visit('/', '198.51.100.7'); // a guest who is here before the flood
    $early = $_COOKIE;
    same(true, isset($early[Pass::COOKIE]), 'guests get a pass while it is quiet');
    for ($i = 0; $i < 18; $i++) {
        same(null, visit('/file/x' . $i, '192.0.2.' . $i, FIREFOX, [], false), 'before the flood counts as one');
    }
    same('check', page(visit('/file/a', '192.0.2.100', FIREFOX, [], false)), 'the flood switches it on');
    same(['check_on'], logged(), 'logged');
    same('check', page(visit('/file/a?b=1', '192.0.2.101', FIREFOX, [], false)), 'the next one gets it too');
    $_COOKIE = $early;
    same(null, visit('/', '198.51.100.7'), 'who was here already does not see it');
    same(null, visit('/', '198.51.100.200'), 'also on another address in the same network');
    same('check', page(visit('/', '203.0.113.5')), 'but the pass is no good elsewhere');

    $shown = visit('/file/a?b=1', '192.0.2.101', FIREFOX, [], false);
    same('/file/a?b=1', $shown['return'], 'it knows where you wanted to go');
    $verify = static fn (string $puzzle, string $answer, string $return = '/file/a?b=1'): string => Limiter::VERIFY . '?' . http_build_query(['puzzle' => $puzzle, 'answer' => $answer, 'return' => $return]);
    $answer = solve($shown['puzzle']);
    visit($verify($shown['puzzle'], '1' . $answer), '192.0.2.101', FIREFOX, [], false);
    same(false, isset($_COOKIE[Pass::COOKIE]), 'a wrong answer gives no pass');
    visit($verify($shown['puzzle'], $answer), '203.0.113.9', FIREFOX, [], false);
    same(false, isset($_COOKIE[Pass::COOKIE]), 'the answer of somebody else gives no pass');
    visit($verify(substr_replace($shown['puzzle'], '9', 0, 1), $answer), '192.0.2.101', FIREFOX, [], false);
    same(false, isset($_COOKIE[Pass::COOKIE]), 'a puzzle we did not make gives no pass');
    same(['page' => 'return', 'to' => '/file/a?b=1'], visit($verify($shown['puzzle'], $answer), '192.0.2.101', FIREFOX, [], false), 'the right answer sends you on');
    same(null, visit('/file/a?b=1', '192.0.2.101'), 'and lets you in');
    $clock += 86401;
    same(false, (new Pass('x', '', 1))->isValid(), 'a made-up pass is no good');
    foreach (['https://evil.example/', '//evil.example', '/\\evil.example', "/a\r\nX: 1", 'javascript:alert(1)', Limiter::VERIFY, ''] as $bad) {
        same('/', visit($verify('x', '1', $bad))['to'], 'never sent to ' . json_encode($bad));
    }

    fresh(['guard_threshold' => 20, 'guard_hold' => 30]);
    for ($i = 0; $i < 25; $i++) {
        visit('/', '192.0.2.' . $i, FIREFOX, [], false);
    }
    $clock += 1799;
    same('check', page(visit('/', '192.0.2.250', FIREFOX, [], false)), 'it stays on for a while');
    $clock += 2;
    same(null, visit('/', '192.0.2.251', FIREFOX, [], false), 'and goes off by itself when it is quiet');
    same(['check_on', 'check_off'], logged(), 'both logged');

    fresh(['guard_threshold' => 20, 'guard_hold' => 5]);
    for ($minute = 0; $minute < 20; $minute++) {
        for ($i = 0; $i < 5; $i++) {
            $stopped = visit('/', '192.0.2.' . ($minute * 5 + $i), FIREFOX, [], false);
        }
        $clock += 60;
    }
    same(['check', ['check_on']], [page($stopped), logged()], 'it stays on as long as the flood goes on');
    $guard = static fn (): Guard => (new Limiter($db, new Options($db)))->guard();
    $guard()->switchOff(true);
    same(null, visit('/', '192.0.2.251', FIREFOX, [], false), 'off by hand, and the same flood does not switch it straight back on');
    $guard()->switchOn(true, 0, 60);
    same('check', page(visit('/', '192.0.2.252', FIREFOX, [], false)), 'on by hand');

    fresh(['guard' => 'off', 'guard_threshold' => 10]);
    for ($i = 0; $i < 30; $i++) {
        $stopped = visit('/', '192.0.2.' . $i, FIREFOX, [], false);
    }
    same([null, false], [$stopped, isset($_COOKIE[Pass::COOKIE])], 'never, and then no cookie either');
    $guard()->switchOn(true, 0, 60);
    same('check', page(visit('/', '192.0.2.252', FIREFOX, [], false)), 'but still by hand');

    // ---- robots

    fresh(['guest_minute' => 2, 'guard' => 'always']);
    $asked = 0;
    Robots::$reverse = static function (string $ip) use (&$asked): string {
        $asked++;

        return ['192.0.2.1' => 'crawl-1.googlebot.com', '192.0.2.2' => 'host.example.net', '192.0.2.3' => '192.0.2.3', '192.0.2.4' => 'crawl-4.googlebot.com', '192.0.2.5' => 'evilgooglebot.com'][$ip] ?? '';
    };
    Robots::$forward = static fn (string $host): array => ['crawl-1.googlebot.com' => ['192.0.2.1'], 'crawl-4.googlebot.com' => ['198.51.100.1'], 'evilgooglebot.com' => ['192.0.2.5']][$host] ?? [];
    for ($i = 0; $i < 10; $i++) {
        same(null, visit('/file/' . $i, '192.0.2.1', GOOGLE), 'the real Google is never limited');
    }
    same(1, $asked, 'and is looked up once');
    same([], logged(), 'nothing to log');
    foreach (['192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5'] as $ip) {
        same('check', page(visit('/', $ip, GOOGLE)), $ip . ' only says it is Google');
    }
    same(['fake_robot', 'fake_robot', 'fake_robot'], logged(), 'an address without a name is not called a fake');
    same(null, visit('/', '198.51.100.30', 'facebookexternalhit/1.1'), 'link previews never get the check');
    visit('/', '198.51.100.30', 'facebookexternalhit/1.1');
    same('slow', page(visit('/', '198.51.100.30', 'facebookexternalhit/1.1')), 'but do have a limit');

    fresh(['guard_threshold' => 10]);
    for ($i = 0; $i < 30; $i++) {
        $stopped = visit('/', '192.0.2.' . $i, 'AhrefsBot/7.0', [], false);
    }
    same(null, $stopped, 'robots that say so do not count as a flood');

    // ---- behind a proxy that Fyuhls does not know

    fresh(['guest_minute' => 1]);
    Setting::set('trust_cloudflare', '0', 'security');
    foreach (['162.158.1.1' => 'cloudflare', '10.0.0.2' => 'proxy', '198.51.100.50' => null] as $ip => $problem) {
        for ($i = 0; $i < 5; $i++) {
            $stopped = visit('/', $ip, FIREFOX, ['HTTP_X_FORWARDED_FOR' => '203.0.113.77', 'HTTP_CF_CONNECTING_IP' => '203.0.113.77']);
        }
        same([$problem, $problem ? null : 'slow'], [Limiter::proxyProblem(), page($stopped)], 'sent by ' . $ip);
    }

    // ---- the settings form

    fresh();
    $options = new Options($db);
    $wrong = $options->save(['guest_minute' => '-1', 'guard_threshold' => '5', 'allow_ips' => "nonsense\n1.2.3.4/33", 'skip_paths' => "/\nfoo", 'robot_domains' => 'a b'] + array_map('strval', Options::DEFAULTS));
    same(7, count($wrong), 'mistakes are found');
    same(60, (new Options($db))->int('guest_minute'), 'and nothing is saved then');

    // ---- cleaning up

    fresh(['guest_minute' => 1, 'log_days' => 1]);
    visit();
    visit();
    $clock += 3 * 86400;
    Tables::cleanup($db, new Options($db));
    foreach (['rate_limit_hits', 'rate_limit_blocks', 'rate_limit_minutes', 'rate_limit_log'] as $table) {
        same(0, (int) $db->query("SELECT COUNT(*) FROM $table")->fetchColumn(), $table . ' is cleaned up');
    }

    // ---- put everything back

    foreach (array_keys(Tables::schema()) as $table) {
        $db->exec("DELETE FROM $table");
    }
    Options::forget($db);
    $db->exec("DELETE FROM settings WHERE setting_key = 'trust_cloudflare'");
    foreach ($before as $key => $value) {
        $db->prepare('INSERT INTO settings (setting_key, setting_value, setting_group) VALUES (?, ?, ?)')->execute([$key, $value, $key === 'trust_cloudflare' ? 'security' : 'plugin_rate_limit']);
    }
    ob_end_clean();
    echo "$passed passed, $failed failed\n";
    exit($failed ? 1 : 0);
}
