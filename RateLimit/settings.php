<?php

/**
 * The settings page, at Admin, Plugins, settings. Fyuhls includes this file for admins who may manage plugins, and has
 * checked the CSRF token of a form before that.
 */

use App\Core\Auth;
use App\Core\Csrf;
use App\Core\Database;
use App\Core\Logger;
use App\Service\EncryptionService;
use Plugin\RateLimit\Guard;
use Plugin\RateLimit\Limiter;
use Plugin\RateLimit\Options;
use Plugin\RateLimit\Tables;

if (!class_exists(Auth::class) || !Auth::isSuperAdmin() || !class_exists(Limiter::class)) {
    http_response_code(403);
    exit;
}

(static function (): void {
    $db = Database::getInstance()->getConnection();
    $settings = new Options($db);
    if (!Tables::ready($settings)) {
        Tables::create($db);
    }

    $limiter = new Limiter($db, $settings);
    $guard = $limiter->guard();
    $here = '/admin/plugins/settings/RateLimit';
    $e = static fn ($text): string => htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
    $wrong = [];
    $typed = [];

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $action = (string) ($_POST['action'] ?? '');
        $done = null;

        if ($action === 'save') {
            $typed = $_POST;
            $wrong = $settings->save($_POST);
            $done = $wrong ? null : 'Saved.';
        } elseif ($action === 'check_on') {
            $guard->switchOn(true, 0, 60);
            $done = 'The browser check is on for an hour.';
        } elseif ($action === 'check_off') {
            $guard->switchOff(true);
            $done = 'The browser check is off.';
        } elseif ($action === 'unblock' || $action === 'unblock_all') {
            // with their counters, or the next page would block them again
            if ($action === 'unblock') {
                $visitor = (string) ($_POST['visitor'] ?? '');
                $db->prepare('DELETE FROM rate_limit_blocks WHERE visitor = ?')->execute([$visitor]);
                $db->prepare('DELETE FROM rate_limit_hits WHERE visitor = ?')->execute([$visitor]);
            } else {
                $db->exec('DELETE FROM rate_limit_hits');
                $db->exec('DELETE FROM rate_limit_blocks');
            }
            $limiter->log('unblock', $action === 'unblock' ? 'One visitor, by hand' : 'Everyone, by hand', false);
            $done = $action === 'unblock' ? 'Unblocked.' : 'Everyone is unblocked.';
        } elseif ($action === 'clear_log') {
            $db->exec('DELETE FROM rate_limit_log');
            $done = 'The log is empty.';
        }

        if ($done !== null) {
            Logger::info('rate limit plugin: changed by an admin', ['action' => $action, 'admin_id' => Auth::id()]);
            $_SESSION['success'] = $done;
            header('Location: ' . $here);

            return;
        }
    }

    Tables::cleanup($db, $settings);

    $value = static fn (string $name) => is_scalar($typed[$name] ?? null) ? (string) $typed[$name] : $settings->text($name);
    $ticked = static fn (string $name): bool => $typed ? ($typed[$name] ?? '') === '1' : $settings->bool($name);
    $address = static function (?string $secret): string {
        try {
            return (string) EncryptionService::decrypt($secret);
        } catch (\Throwable) {
            return '';
        }
    };

    $enabled = $settings->bool('enabled');
    $mode = $settings->text('guard');
    $on = $enabled && $guard->isOn();
    $state = $guard->state();
    $recent = $guard->recent();
    $proxy = Limiter::proxyProblem();
    $blocks = $db->query('SELECT * FROM rate_limit_blocks ORDER BY created_at DESC LIMIT 100')->fetchAll(\PDO::FETCH_ASSOC);
    $log = $db->query('SELECT * FROM rate_limit_log ORDER BY id DESC LIMIT 100')->fetchAll(\PDO::FETCH_ASSOC);
    $day = $db->query('SELECT COALESCE(SUM(checked), 0) AS checked, COALESCE(SUM(passed), 0) AS passed FROM rate_limit_minutes WHERE minute >= ' . (intdiv(time(), 60) - 1440))->fetch(\PDO::FETCH_ASSOC);
    $over = (int) $db->query("SELECT COUNT(*) FROM rate_limit_log WHERE type IN ('limit_minute', 'limit_hour') AND created_at >= " . (time() - 86400))->fetchColumn();
    $types = ['limit_minute' => 'Over the limit per minute', 'limit_hour' => 'Over the limit per hour', 'check_on' => 'Browser check on',
        'check_off' => 'Browser check off', 'fake_robot' => 'Fake search engine', 'unblock' => 'Unblocked'];

    $number = static function (string $name, string $after, int $low = 0) use ($value, $e): string {
        return '<div class="input-group rl-number"><input type="number" class="form-control" id="rl_' . $name . '" name="' . $name . '" min="' . $low . '" value="' . $e($value($name)) . '" required>'
            . ($after === '' ? '' : '<span class="input-group-text">' . $after . '</span>') . '</div>';
    };
    $radio = static function (string $name, array $choices) use ($value, $e): string {
        $html = '';
        foreach ($choices as $key => [$label, $help]) {
            $html .= '<div class="form-check"><input class="form-check-input" type="radio" name="' . $name . '" id="rl_' . $name . '_' . $key . '" value="' . $key . '"' . ($value($name) === $key ? ' checked' : '') . '>'
                . '<label class="form-check-label" for="rl_' . $name . '_' . $key . '">' . $e($label) . '</label><div class="form-text">' . $e($help) . '</div></div>';
        }

        return $html;
    };

    include BASE_PATH . '/src/View/admin/header.php';
    ?>
<style>
.rl-number { width: fit-content; flex-wrap: nowrap; }
.rl-number input { width: 130px; flex: 0 1 auto; }
.rl-number .input-group-text { font-size: .875rem; }
.rl-row .form-check { margin-bottom: .6rem; }
.rl-row .form-check .form-text { margin: 0; }
.rl-row { display: grid; grid-template-columns: minmax(180px, 260px) minmax(0, 1fr); gap: .5rem 2rem; padding: 1.1rem 0; border-top: 1px solid #e2e8f0; }
.rl-row:first-of-type { border-top: 0; padding-top: 0; }
.rl-row > .rl-name { font-weight: 600; }
.rl-limits { width: auto; }
.rl-limits th, .rl-limits td { padding: .35rem 1.5rem .35rem 0; border: 0; background: none; vertical-align: middle; text-transform: none; letter-spacing: 0; font-size: .9rem; }
.rl-limits input { max-width: 150px; }
.rl-facts { display: flex; flex-wrap: wrap; gap: 1rem 3rem; margin: 0; }
.rl-facts dt { font-weight: 400; color: #64748b; font-size: .875rem; }
.rl-facts dd { margin: 0; font-size: 1.35rem; font-weight: 600; }
.rl-path { overflow-wrap: anywhere; }
@media (max-width: 767px) {
    .rl-row { grid-template-columns: minmax(0, 1fr); }
    /* each line of the log becomes a small block */
    .rl-log thead, .rl-log td:empty { display: none; }
    .rl-log tr { display: block; padding: .6rem 0; border-top: 1px solid #e2e8f0; }
    .rl-log td { display: block; padding: .1rem 0 !important; border: 0; }
    .rl-log td:nth-child(2) { font-weight: 600; }
}
</style>

<div class="page-header">
    <h1>Rate limit</h1>
    <a href="/admin/plugins" class="btn btn-outline-secondary btn-sm">Back to plugins</a>
</div>

<?php if ($wrong): ?>
    <div class="alert alert-danger" role="alert"><b>Not saved.</b><ul class="mb-0"><?php foreach ($wrong as $line): ?><li><?= $e($line) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>

<?php if ($proxy === 'cloudflare'): ?>
    <div class="alert alert-warning" role="alert"><b>The limits do nothing yet.</b> Your site is behind Cloudflare, but Fyuhls does not know that, so all visitors seem to have the same address. Turn on the trusted proxy setting for Cloudflare in <a href="/admin/configuration?tab=security">Configuration, Security</a>.</div>
<?php elseif ($proxy === 'proxy'): ?>
    <div class="alert alert-warning" role="alert"><b>The limits do nothing yet.</b> Your site is behind a proxy that Fyuhls does not trust, so all visitors seem to have the same address. Set up the trusted proxy in <a href="/admin/configuration?tab=security">Configuration, Security</a>.</div>
<?php endif; ?>

<div class="card mb-4"><div class="card-body">
    <h2 class="h5">Browser check:
        <?php if (!$enabled): ?>off, because the plugin is switched off below
        <?php elseif ($on): ?><span class="text-danger">on</span> until <?= $e(date('H:i', $state['until'])) ?><?= $state['manual'] ? '' : ', or longer if the flood goes on' ?>
        <?php elseif ($mode === 'always'): ?><span class="text-danger">always on</span>
        <?php elseif ($mode === 'off'): ?>off
        <?php else: ?>off, waiting for a flood
        <?php endif; ?></h2>
    <p class="text-muted">A short "Checking your browser" page that people pass by themselves, and most bots never do.</p>
    <dl class="rl-facts mb-3">
        <div><dt>New guests in 10 minutes</dt><dd><?= number_format($recent) ?><?php if ($mode === 'auto'): ?> <small class="text-muted fw-normal">of <?= number_format($settings->int('guard_threshold')) ?></small><?php endif; ?></dd></div>
        <div><dt>Blocked now</dt><dd><?= number_format(count($blocks)) ?><?= count($blocks) === 100 ? '+' : '' ?></dd></div>
        <div><dt>Over a limit, last 24 hours</dt><dd><?= number_format($over) ?></dd></div>
        <div><dt>Checks shown, last 24 hours</dt><dd><?= number_format((int) $day['checked']) ?></dd></div>
        <div><dt>Checks solved, last 24 hours</dt><dd><?= number_format((int) $day['passed']) ?></dd></div>
    </dl>
    <?php if ($enabled && $mode !== 'always'): ?>
        <form method="post" action="<?= $here ?>"><?= Csrf::field() ?>
            <?php if ($on): ?>
                <button class="btn btn-outline-secondary" name="action" value="check_off">Switch it off</button>
            <?php else: ?>
                <button class="btn btn-outline-secondary" name="action" value="check_on">Switch it on for an hour</button>
            <?php endif; ?>
        </form>
    <?php endif; ?>
</div></div>

<form method="post" action="<?= $here ?>">
<?= Csrf::field() ?>
<div class="card mb-4"><div class="card-body">
    <h2 class="h5 mb-3">Limits</h2>
    <div class="rl-row">
        <div class="rl-name">Plugin</div>
        <div class="form-check form-switch">
            <input class="form-check-input" type="checkbox" role="switch" id="rl_enabled" name="enabled" value="1"<?= $ticked('enabled') ? ' checked' : '' ?>>
            <label class="form-check-label" for="rl_enabled">Limit requests on this site</label>
            <div class="form-text">Staff are never limited.</div>
        </div>
    </div>
    <div class="rl-row">
        <div class="rl-name">Pages a visitor may open</div>
        <div>
            <table class="rl-limits">
                <thead><tr><th></th><th scope="col">Per minute</th><th scope="col">Per hour</th></tr></thead>
                <tbody>
                <?php foreach (['guest' => 'Guests', 'free' => 'Free accounts', 'paid' => 'Paid accounts'] as $level => $label): ?>
                    <tr><th scope="row" class="fw-normal"><?= $label ?></th>
                    <?php foreach (['minute', 'hour'] as $period): ?>
                        <td><input type="number" class="form-control" name="<?= $level ?>_<?= $period ?>" min="0" value="<?= $e($value($level . '_' . $period)) ?>" required aria-label="<?= $label ?>, per <?= $period ?>"></td>
                    <?php endforeach; ?></tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            <div class="form-text">0 means no limit. Guests are counted per address. Images, uploads, the API and payment messages never count.</div>
        </div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_block_minutes">Block for</label>
        <div><?= $number('block_minutes', 'minutes') ?><div class="form-text">Who goes over a limit only gets the "Slow down" page for this long. 0 means until the minute or hour is over.</div></div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_message">Your own message</label>
        <div><textarea class="form-control" id="rl_message" name="message" rows="2" maxlength="500"><?= $e($value('message')) ?></textarea>
            <div class="form-text">For the "Slow down" page. Leave it empty for the normal text. {minutes} and {seconds} become the time left.</div></div>
    </div>
</div></div>

<div class="card mb-4"><div class="card-body">
    <h2 class="h5 mb-3">Browser check</h2>
    <div class="rl-row">
        <div class="rl-name">When guests get it</div>
        <div><?= $radio('guard', [
            'auto' => ['During a flood', 'Switches on and off by itself.'],
            'always' => ['Always', 'Every new guest gets it once.'],
            'off' => ['Never', 'You can still switch it on by hand, at the top of this page.'],
        ]) ?></div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_guard_threshold">Switch on after</label>
        <div><?= $number('guard_threshold', 'new guests in 10 minutes', 10) ?><div class="form-text">Well above a normal busy moment. The number at the top of this page shows how many there are now.</div></div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_guard_hold">Keep it on for</label>
        <div><?= $number('guard_hold', 'minutes', 1) ?><div class="form-text">Counted from when the flood stops.</div></div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_pass_hours">Do not check again for</label>
        <div><?= $number('pass_hours', 'hours', 1) ?>
            <div class="form-check mt-2"><input class="form-check-input" type="checkbox" id="rl_pass_network" name="pass_network" value="1"<?= $ticked('pass_network') ? ' checked' : '' ?>>
            <label class="form-check-label" for="rl_pass_network">Only on the same network</label>
            <div class="form-text mt-0">Stops bots from sharing one solved check. People who change network are checked again.</div></div></div>
    </div>
</div></div>

<div class="card mb-4"><div class="card-body">
    <h2 class="h5 mb-3">Who and what is let through</h2>
    <div class="rl-row">
        <div class="rl-name">Search engines</div>
        <div><?= $radio('robots', [
            'verified' => ['Only real ones', 'Their address has to belong to one of the domains below. Fakes are logged.'],
            'all' => ['Everything that says it is a robot', 'Easy to get around: any bot can say that.'],
            'none' => ['None', 'Search engines are limited like guests. This can hurt how your site is found.'],
        ]) ?>
            <label class="form-label mt-2" for="rl_robot_domains">Domains of search engines</label>
            <textarea class="form-control font-monospace" id="rl_robot_domains" name="robot_domains" rows="5"><?= $e($value('robot_domains')) ?></textarea></div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_allow_ips">Addresses</label>
        <div><textarea class="form-control font-monospace" id="rl_allow_ips" name="allow_ips" rows="3" placeholder="203.0.113.7"><?= $e($value('allow_ips')) ?></textarea>
            <div class="form-text">One per line, or a range such as 203.0.113.0/24. For your own servers and uptime checks. What comes after a # is a note.</div></div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_skip_paths">Pages</label>
        <div><textarea class="form-control font-monospace" id="rl_skip_paths" name="skip_paths" rows="3"><?= $e($value('skip_paths')) ?></textarea>
            <div class="form-text">One per line: how their address starts. Keep /download/ here, because download programs ask for the same file many times. Fyuhls checks those links itself.</div></div>
    </div>
    <div class="rl-row">
        <label class="rl-name" for="rl_log_days">Keep the log for</label>
        <div><?= $number('log_days', 'days') ?><div class="form-text">0 means no log.</div></div>
    </div>
</div></div>
<p><button class="btn btn-primary" name="action" value="save">Save</button></p>
</form>

<div class="card mb-4"><div class="card-body">
    <div class="d-flex justify-content-between align-items-center mb-2"><h2 class="h5 mb-0">Blocked now</h2>
        <?php if ($blocks): ?><form method="post" action="<?= $here ?>"><?= Csrf::field() ?><button class="btn btn-outline-secondary btn-sm" name="action" value="unblock_all">Unblock everyone</button></form><?php endif; ?></div>
    <?php if (!$blocks): ?><p class="text-muted mb-0">Nobody is blocked.</p><?php else: ?>
    <div class="table-responsive"><table class="table mb-0">
        <thead><tr><th scope="col">Visitor</th><th scope="col">Why</th><th scope="col">Until</th><th></th></tr></thead><tbody>
        <?php foreach ($blocks as $row): ?>
            <tr><td><?= $row['user_id'] ? '<a href="/admin/users/edit/' . (int) $row['user_id'] . '">Account ' . (int) $row['user_id'] . '</a>, ' : '' ?><?= $e($address($row['ip'])) ?></td>
                <td><?= $e($types[$row['reason']] ?? $row['reason']) ?></td><td><?= $e(date('H:i', (int) $row['expires_at'])) ?></td>
                <td class="text-end"><form method="post" action="<?= $here ?>"><?= Csrf::field() ?><input type="hidden" name="visitor" value="<?= $e($row['visitor']) ?>"><button class="btn btn-outline-secondary btn-sm" name="action" value="unblock">Unblock</button></form></td></tr>
        <?php endforeach; ?>
    </tbody></table></div><?php endif; ?>
</div></div>

<div class="card mb-4"><div class="card-body">
    <div class="d-flex justify-content-between align-items-center mb-2"><h2 class="h5 mb-0">Log</h2>
        <?php if ($log): ?><form method="post" action="<?= $here ?>"><?= Csrf::field() ?><button class="btn btn-outline-secondary btn-sm" name="action" value="clear_log">Empty the log</button></form><?php endif; ?></div>
    <?php if (!$log): ?><p class="text-muted mb-0">Nothing has happened yet.</p><?php else: ?>
    <div class="table-responsive"><table class="table mb-0 rl-log">
        <thead><tr><th scope="col">When</th><th scope="col">What</th><th scope="col">Visitor</th><th scope="col">Page</th><th scope="col">Details</th></tr></thead><tbody>
        <?php foreach ($log as $row): ?>
            <tr><td class="text-nowrap"><?= $e(date('j M H:i', (int) $row['created_at'])) ?></td><td><?= $e($types[$row['type']] ?? $row['type']) ?></td>
                <td><?= $row['user_id'] ? 'Account ' . (int) $row['user_id'] . ', ' : '' ?><?= $e($address($row['ip'])) ?></td>
                <td class="rl-path"><?= $e($row['path']) ?></td><td><?= $e($row['detail']) ?></td></tr>
        <?php endforeach; ?>
    </tbody></table></div><p class="form-text mb-0">The last 100.</p><?php endif; ?>
</div></div>
<?php
    include BASE_PATH . '/src/View/admin/footer.php';
})();
