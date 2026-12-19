<?php

namespace Plugin\RateLimit;

use App\Core\Config;
use App\Model\Setting;

/** The two small pages a stopped visitor gets. They load nothing else, so a flood costs as little as possible. */
final class Pages
{
    /** @param array<string, mixed> $result */
    public static function send(array $result, Options $settings): void
    {
        header('Cache-Control: no-store, private');
        header('X-Robots-Tag: noindex');

        if ($result['page'] === 'return') {
            header('Location: ' . $result['to'], true, 302);

            return;
        }

        $slow = $result['page'] === 'slow';
        $wait = $slow ? max(1, $result['wait']) : 5;
        http_response_code($slow ? 429 : 503);
        header('Retry-After: ' . $wait);

        $message = $slow ? self::message($settings, $wait) : 'Please reload the page to continue.';

        if (self::wantsJson()) {
            header('Content-Type: application/json');
            // "message" and "error" are what the scripts of Fyuhls look for
            echo json_encode(['success' => false, 'error' => $message, 'message' => $message]);

            return;
        }

        header('Content-Type: text/html; charset=UTF-8');
        echo $slow ? self::slow($message, $wait, $result['blocked']) : self::check($result['puzzle'], $result['return']);
    }

    private static function message(Options $settings, int $wait): string
    {
        $own = $settings->text('message');

        return $own === '' ? 'You are opening pages faster than this site allows. Please wait a moment, then carry on.'
            : strtr($own, ['{minutes}' => (string) max(1, (int) ceil($wait / 60)), '{seconds}' => (string) $wait]);
    }

    private static function wantsJson(): bool
    {
        $accept = (string) ($_SERVER['HTTP_ACCEPT'] ?? '');

        return strtolower((string) ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '')) === 'xmlhttprequest'
            || (str_contains($accept, 'application/json') && !str_contains($accept, 'text/html'))
            || ($_SERVER['HTTP_SEC_FETCH_DEST'] ?? '') === 'empty';
    }

    private static function slow(string $message, int $wait, bool $blocked): string
    {
        // After a block they reload themselves, so that forgotten tabs do not all come back at once.
        $script = 'var left=' . $wait . ',auto=' . ($blocked ? 'false' : 'true') . ',el=document.getElementById("left"),again=document.getElementById("again");'
            . 'function show(n){var m=Math.floor(n/60),s=n%60;return m?m+":"+(s<10?"0":"")+s:n+" s";}el.textContent=show(left);'
            . 'var timer=setInterval(function(){left--;if(left>0){el.textContent=show(left);return;}clearInterval(timer);'
            . 'el.parentNode.hidden=true;again.hidden=false;if(auto)location.reload();},1000);';

        return self::page('Slow down a little', '<div class="icon" aria-hidden="true">&#9201;</div><h1>Slow down a little</h1>'
            . '<p>' . nl2br(self::e($message)) . '</p><p class="muted">You can try again in <b id="left">' . $wait . ' s</b></p>'
            . '<a class="button" id="again" href="" hidden>Try again</a><script>' . $script . '</script>');
    }

    private static function check(string $puzzle, string $return): string
    {
        $data = json_encode(['puzzle' => $puzzle, 'bits' => Pass::BITS, 'verify' => Limiter::VERIFY, 'back' => $return],
            JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);

        return self::page('Checking your browser', '<div class="icon" aria-hidden="true"><div class="spin"></div></div><h1>Checking your browser</h1>'
            . '<p>This site is getting a lot of automated traffic right now, so we are making sure you are a person. It only takes a moment.</p>'
            . '<div class="bar"><i id="bar"></i></div><noscript><p><b>Please turn on JavaScript and reload the page.</b></p></noscript>'
            . '<script>var CHECK=' . $data . ';' . file_get_contents(__DIR__ . '/check.js') . '</script>');
    }

    private static function page(string $title, string $body): string
    {
        $site = self::e((string) Setting::getOrConfig('app.name', Config::get('app_name', 'Fyuhls')));
        $title = self::e($title);

        return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>$title | $site</title>
<style>
:root { color-scheme: light dark; --bg: #f3f5f8; --card: #fff; --text: #1d2939; --muted: #667085; --accent: #2563eb; --soft: #e6edfd; --border: #e4e7ec; --on: #fff; }
@media (prefers-color-scheme: dark) { :root { --bg: #0b0f17; --card: #151b26; --text: #e5e7eb; --muted: #98a2b3; --accent: #60a5fa; --soft: #1d2b45; --border: #263041; --on: #0b0f17; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px;
  background: var(--bg); color: var(--text); font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
main { width: 100%; max-width: 460px; background: var(--card); border: 1px solid var(--border); border-radius: 14px;
  padding: 32px 28px; text-align: center; box-shadow: 0 10px 30px rgba(0, 0, 0, .08); }
.site { font-size: 14px; margin-bottom: 18px; }
.site a { color: var(--muted); text-decoration: none; }
h1 { font-size: 21px; margin: 12px 0 8px; }
p { margin: 0 0 12px; overflow-wrap: anywhere; }
.muted { color: var(--muted); font-size: 14px; }
.icon { width: 52px; height: 52px; margin: 0 auto; border-radius: 50%; display: flex; align-items: center; justify-content: center;
  background: var(--soft); color: var(--accent); font-size: 26px; }
.spin { width: 28px; height: 28px; border: 3px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin .8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .spin { animation-duration: 4s; } }
.bar { height: 6px; border-radius: 3px; background: var(--border); overflow: hidden; margin: 16px 0 6px; }
.bar i { display: block; height: 100%; width: 0; background: var(--accent); transition: width .2s; }
.button { display: inline-block; margin-top: 8px; padding: 9px 18px; border-radius: 8px; background: var(--accent); color: var(--on); text-decoration: none; font-weight: 600; }
[hidden] { display: none; }
</style>
</head>
<body>
<main>
<div class="site"><a href="/">$site</a></div>
$body
</main>
</body>
</html>
HTML;
    }

    private static function e(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }
}
