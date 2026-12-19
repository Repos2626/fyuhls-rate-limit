<?php

namespace Plugin\RateLimit;

use App\Core\Database;
use App\Core\Logger;
use App\Core\PluginInterface;
use App\Core\PluginManager;
use App\Core\Router;

require_once __DIR__ . '/Options.php';
require_once __DIR__ . '/Tables.php';
require_once __DIR__ . '/Robots.php';
require_once __DIR__ . '/Pass.php';
require_once __DIR__ . '/Guard.php';
require_once __DIR__ . '/Limiter.php';
require_once __DIR__ . '/Pages.php';

class RateLimitPlugin implements PluginInterface
{
    /** Called on every request, as soon as the plugin is loaded. */
    public function registerRoutes(Router $router): void
    {
        // app_boot runs after the session, maintenance mode and 2FA, and before any page is built
        PluginManager::addAction('app_boot', [self::class, 'boot'], 1);
    }

    public static function boot(): void
    {
        try {
            $db = Database::getInstance()->getConnection();
            $settings = new Options($db);

            if (!$settings->bool('enabled')) {
                return;
            }

            if (!Tables::ready($settings)) {
                Tables::create($db);
            }

            $result = (new Limiter($db, $settings))->check();
        } catch (\Throwable $e) {
            // never take the site down because of the limiter
            Logger::error('rate limit plugin: the request was let through after an error', ['error' => $e->getMessage()]);

            return;
        }

        if ($result !== null) {
            Pages::send($result, $settings);
            exit;
        }
    }

    /**
     * Creating or dropping a table ends the transaction that Fyuhls wraps around these calls, and Fyuhls then
     * reports an error. So tables are made on the first request, and dropped after the uninstall is done.
     */
    public function install(): bool
    {
        return true;
    }

    public function activate(): bool
    {
        return true;
    }

    public function deactivate(): bool
    {
        return true;
    }

    public function uninstall(): bool
    {
        $db = Database::getInstance()->getConnection();
        Options::forget($db);

        register_shutdown_function(static function () use ($db): void {
            try {
                // still listed: the uninstall was undone, so keep the tables
                $left = $db->query("SELECT COUNT(*) FROM plugins WHERE directory = 'RateLimit'");
                if ($left && (int) $left->fetchColumn() === 0) {
                    Tables::drop($db);
                }
            } catch (\Throwable $e) {
                Logger::warning('rate limit plugin: its tables could not be removed', ['error' => $e->getMessage()]);
            }
        });

        return true;
    }

    public function getDatabaseSchema(): array
    {
        return ['tables' => Tables::schema()];
    }
}
