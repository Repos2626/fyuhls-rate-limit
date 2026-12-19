<?php

namespace Plugin\RateLimit;

use PDO;

/** The plugin's own tables. Guests are stored as a keyed hash, and addresses encrypted, as Fyuhls does itself. */
final class Tables
{
    private const VERSION = 1;

    /** @return array<string, array<string, mixed>> In the form that the database repair tool of Fyuhls uses */
    public static function schema(): array
    {
        return [
            // requests per visitor, per minute (m) and hour (h). The marks n and i say that going over was logged
            'rate_limit_hits' => [
                'columns' => [
                    'visitor' => 'CHAR(32) NOT NULL',
                    'period' => 'CHAR(1) NOT NULL',
                    'bucket' => 'INT UNSIGNED NOT NULL',
                    'hits' => 'INT UNSIGNED NOT NULL DEFAULT 0',
                ],
                'primary' => ['visitor', 'period', 'bucket'],
                'indexes' => ['rate_limit_hits_bucket' => 'INDEX rate_limit_hits_bucket (period, bucket)'],
            ],
            'rate_limit_blocks' => [
                'columns' => [
                    'visitor' => 'CHAR(32) NOT NULL',
                    'user_id' => 'BIGINT UNSIGNED NULL',
                    'ip' => 'VARCHAR(255) NULL /* Encrypted */',
                    'reason' => 'VARCHAR(32) NOT NULL',
                    'created_at' => 'INT UNSIGNED NOT NULL',
                    'expires_at' => 'INT UNSIGNED NOT NULL',
                ],
                'primary' => 'visitor',
                'indexes' => ['rate_limit_blocks_expires' => 'INDEX rate_limit_blocks_expires (expires_at)'],
            ],
            // per minute: guests without a pass, how many got the check, and how many solved it
            'rate_limit_minutes' => [
                'columns' => [
                    'minute' => 'INT UNSIGNED NOT NULL',
                    'requests' => 'INT UNSIGNED NOT NULL DEFAULT 0',
                    'checked' => 'INT UNSIGNED NOT NULL DEFAULT 0',
                    'passed' => 'INT UNSIGNED NOT NULL DEFAULT 0',
                ],
                'primary' => 'minute',
            ],
            // which addresses really belong to the search engine they say they are
            'rate_limit_robots' => [
                'columns' => [
                    'address' => 'CHAR(32) NOT NULL',
                    'host' => 'VARCHAR(190) NOT NULL',
                    'verified' => 'TINYINT(1) NOT NULL DEFAULT 0',
                    'expires_at' => 'INT UNSIGNED NOT NULL',
                ],
                'primary' => 'address',
                'indexes' => ['rate_limit_robots_expires' => 'INDEX rate_limit_robots_expires (expires_at)'],
            ],
            'rate_limit_log' => [
                'columns' => [
                    'id' => 'BIGINT UNSIGNED NOT NULL AUTO_INCREMENT',
                    'created_at' => 'INT UNSIGNED NOT NULL',
                    'type' => 'VARCHAR(32) NOT NULL',
                    'user_id' => 'BIGINT UNSIGNED NULL',
                    'ip' => 'VARCHAR(255) NULL /* Encrypted */',
                    'path' => "VARCHAR(190) NOT NULL DEFAULT ''",
                    'detail' => "VARCHAR(250) NOT NULL DEFAULT ''",
                ],
                'primary' => 'id',
                'indexes' => ['rate_limit_log_created' => 'INDEX rate_limit_log_created (created_at)'],
            ],
        ];
    }

    public static function ready(Options $settings): bool
    {
        return $settings->tables() >= self::VERSION;
    }

    public static function create(PDO $db): void
    {
        foreach (self::schema() as $table => $parts) {
            $lines = [];
            foreach ($parts['columns'] as $name => $type) {
                $lines[] = "`$name` $type";
            }
            $lines[] = 'PRIMARY KEY (`' . implode('`, `', (array) $parts['primary']) . '`)';
            array_push($lines, ...array_values($parts['indexes'] ?? []));

            $db->exec("CREATE TABLE IF NOT EXISTS `$table` (" . implode(', ', $lines) . ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci');
        }

        Options::saveTables($db, self::VERSION);
    }

    public static function drop(PDO $db): void
    {
        foreach (array_keys(self::schema()) as $table) {
            $db->exec("DROP TABLE IF EXISTS `$table`");
        }
    }

    /** Fyuhls has no scheduled tasks for plugins, so now and then a request does this. */
    public static function cleanup(PDO $db, Options $settings): void
    {
        $now = time();
        $db->prepare("DELETE FROM rate_limit_hits WHERE period IN ('m', 'n') AND bucket < ?")->execute([intdiv($now, 60) - 1]);
        $db->prepare("DELETE FROM rate_limit_hits WHERE period IN ('h', 'i') AND bucket < ?")->execute([intdiv($now, 3600) - 1]);
        $db->prepare('DELETE FROM rate_limit_blocks WHERE expires_at < ?')->execute([$now]);
        $db->prepare('DELETE FROM rate_limit_minutes WHERE minute < ?')->execute([intdiv($now, 60) - 2880]);
        $db->prepare('DELETE FROM rate_limit_robots WHERE expires_at < ?')->execute([$now]);
        $db->prepare('DELETE FROM rate_limit_log WHERE created_at < ?')->execute([$now - $settings->int('log_days') * 86400]);
    }
}
