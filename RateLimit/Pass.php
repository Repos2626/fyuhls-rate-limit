<?php

namespace Plugin\RateLimit;

use App\Service\SecurityService;

/** The puzzle of the browser check, and the cookie you get for solving it. Nothing about them is stored. */
final class Pass
{
    public const COOKIE = 'rate_limit_pass';

    /** Zero bits the browser has to find: about half a second on a computer, a second or two on a phone. */
    public const BITS = 15;

    private const PUZZLE_SECONDS = 600;

    /** @param string $network What the pass is tied to, or empty */
    public function __construct(private readonly string $secret, private readonly string $network, private readonly int $hours) {}

    public function isValid(): bool
    {
        $cookie = $_COOKIE[self::COOKIE] ?? '';

        return is_string($cookie)
            && preg_match('/^(\d{10})\.([a-f0-9]{64})$/D', $cookie, $part) === 1
            && (int) $part[1] >= time()
            && hash_equals($this->sign('pass|' . $part[1]), $part[2]);
    }

    public function give(): void
    {
        $until = time() + $this->hours * 3600;
        setcookie(self::COOKIE, $until . '.' . $this->sign('pass|' . $until), [
            'expires' => $until,
            'path' => '/',
            'secure' => SecurityService::isHttpsRequest(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public function puzzle(): string
    {
        $start = (time() + self::PUZZLE_SECONDS) . '.' . bin2hex(random_bytes(8));

        return $start . '.' . substr($this->sign('puzzle|' . $start), 0, 32);
    }

    public function isSolved(string $puzzle, string $answer): bool
    {
        return preg_match('/^((\d{10})\.[a-f0-9]{16})\.([a-f0-9]{32})$/D', $puzzle, $part) === 1
            && preg_match('/^\d{1,12}$/D', $answer) === 1
            && (int) $part[2] >= time()
            && hash_equals(substr($this->sign('puzzle|' . $part[1]), 0, 32), $part[3])
            && self::zeroBits(hash('sha256', $puzzle . $answer)) >= self::BITS;
    }

    /** How many zero bits a hexadecimal hash starts with. */
    public static function zeroBits(string $hash): int
    {
        $zeros = strspn($hash, '0');

        return $zeros * 4 + ($zeros < strlen($hash) ? 4 - strlen(decbin(hexdec($hash[$zeros]))) : 0);
    }

    private function sign(string $text): string
    {
        return hash_hmac('sha256', $text . '|' . $this->network, $this->secret);
    }
}
