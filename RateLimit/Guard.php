<?php

namespace Plugin\RateLimit;

use PDO;

/**
 * Switches the browser check on during a flood. A flood often comes from thousands of addresses that each ask for one
 * page, and no limit per address can stop that. But none of them keep the pass cookie, so this counts guests without one.
 */
final class Guard
{
    /** Minutes of guest requests that count towards a flood. */
    public const WINDOW = 10;

    private const OFF = ['until' => 0, 'manual' => false, 'started' => 0, 'peak' => 0, 'looked' => 0, 'off_at' => 0];

    /** @param callable(string, string): void $log */
    public function __construct(private readonly PDO $db, private readonly Options $settings, private $log) {}

    /** @return array{until: int, manual: bool, started: int, peak: int, looked: int, off_at: int} */
    public function state(): array
    {
        return array_intersect_key($this->settings->guard(), self::OFF) + self::OFF;
    }

    /**
     * Counts a guest without a pass, and says whether they get the check.
     *
     * @param  bool  $counts  False for robots that say so: they keep no cookies, but that does not make them a flood
     */
    public function stops(bool $counts): bool
    {
        $mode = $this->settings->text('guard');
        $on = $this->isOn();

        if ($mode === 'off' && !$on) {
            return false;
        }

        $on = $on || $mode === 'always';
        $this->add($counts ? 1 : 0, $on ? 1 : 0, 0);

        if (!$on && $counts && ($recent = $this->recent()) >= $this->settings->int('guard_threshold')) {
            $this->switchOn(false, $recent);
            $this->add(0, 1, 0);
            $on = true;
        }

        return $on;
    }

    public function solved(): void
    {
        $this->add(0, 0, 1);
    }

    /** Requests of guests without a pass in the last 10 minutes. */
    public function recent(): int
    {
        $from = intdiv(time(), 60) - self::WINDOW + 1;

        // switched off by hand: what came before must not switch it straight back on
        if ($off = $this->state()['off_at']) {
            $from = max($from, intdiv($off, 60) + 1);
        }

        $stmt = $this->db->prepare('SELECT COALESCE(SUM(requests), 0) FROM rate_limit_minutes WHERE minute >= ?');
        $stmt->execute([$from]);

        return (int) $stmt->fetchColumn();
    }

    /** Switched on by a flood or by hand, and not run out yet. While the flood goes on, so does the check. */
    public function isOn(): bool
    {
        $state = $this->state();

        if (!$state['started']) {
            return false;
        }

        if ($state['until'] <= time()) {
            $this->switchOff(false);

            return false;
        }

        if (!$state['manual'] && time() - $state['looked'] >= 60) {
            $recent = $this->recent();
            $state['looked'] = time();
            $state['peak'] = max($state['peak'], $recent);
            if ($recent >= $this->settings->int('guard_threshold')) {
                $state['until'] = time() + $this->settings->int('guard_hold') * 60;
            }
            $this->settings->saveGuard($state);
        }

        return true;
    }

    public function switchOn(bool $manual, int $recent = 0, int $minutes = 0): void
    {
        $minutes = $minutes ?: $this->settings->int('guard_hold');
        $now = time();
        $this->settings->saveGuard(['until' => $now + $minutes * 60, 'manual' => $manual, 'started' => $now, 'peak' => $recent, 'looked' => $now] + self::OFF);

        ($this->log)('check_on', $manual ? 'By hand, for ' . $minutes . ' minutes'
            : 'By itself: ' . $recent . ' requests in ' . self::WINDOW . ' minutes from guests without a pass');
    }

    public function switchOff(bool $manual): void
    {
        $state = $this->state();

        if (!$state['started']) {
            return;
        }

        $this->settings->saveGuard(['off_at' => $manual ? time() : 0] + self::OFF);

        $stmt = $this->db->prepare('SELECT COALESCE(SUM(checked), 0), COALESCE(SUM(passed), 0) FROM rate_limit_minutes WHERE minute >= ?');
        $stmt->execute([intdiv($state['started'], 60)]);
        [$checked, $passed] = $stmt->fetch(PDO::FETCH_NUM);

        ($this->log)('check_off', ($manual ? 'By hand' : 'By itself') . ', after ' . max(1, (int) round((time() - $state['started']) / 60))
            . ' min. Times shown: ' . $checked . '. Times solved: ' . $passed);
    }

    private function add(int $requests, int $checked, int $passed): void
    {
        $this->db->prepare('INSERT INTO rate_limit_minutes (minute, requests, checked, passed) VALUES (?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE requests = requests + VALUES(requests), checked = checked + VALUES(checked), passed = passed + VALUES(passed)')
            ->execute([intdiv(time(), 60), $requests, $checked, $passed]);
    }
}
