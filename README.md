# Rate limit for Fyuhls

Stops bots and scrapers from racing through your [Fyuhls](https://github.com/softerfish/fyuhls) site. This free plugin limits how many pages a visitor can open per minute and per hour, and shows a short browser check when bots flood the site. Real search engines are let through.

## Why you need it

A bot that collects your file links never logs in and never sends a form. It just opens one page after another, as fast as your server can answer. Fyuhls has nothing that stops this.

The limits that come with Fyuhls do a different job: they protect against guessed passwords and spam.

| | Fyuhls itself | This plugin |
|---|---|---|
| **Protects against** | Guessed passwords, form spam, too many uploads or downloads | Scrapers and floods of bots |
| **Counts** | Actions, such as login attempts and sent forms | Every page a visitor opens |
| **Over the limit** | That one action is refused | The visitor has to wait before opening more pages |

You need both, and they work side by side.

![The settings page](screenshots/settings.png)

## What it does

- **Limits per minute and per hour**, separate for guests, free accounts and paid accounts.
- **Blocks for a while** when somebody goes over a limit. They see a "Slow down" page with the time left, and you can unblock them with one click.
- **Browser check during a flood.** When many new guests arrive at once, new guests get a page that their browser solves by itself in about a second. Most bots never do. It switches on and off by itself, or you switch it on by hand.
- **Real search engines only.** A bot that says it is Google has to come from Google's network, which is checked with DNS. Fakes are limited like everybody else, and logged.
- **A log** of who went over a limit, and of when the check went on and off.

| Browser check | Over the limit |
|---|---|
| ![Checking your browser](screenshots/check.png) | ![Slow down a little](screenshots/slow-down.png) |

Nothing is loaded from other sites: no captcha service and no tracking.

## Install

You need Fyuhls 1.0.1 and PHP 8.2 or newer.

1. Download `RateLimit-1.0.0.zip` from the [latest release](../../releases/latest). Do not use GitHub's "Source code" ZIP, because Fyuhls does not accept it.
2. In Fyuhls, go to **Admin, Plugins** and upload the ZIP.
3. Click **Install**, then **Activate**.
4. Click **Settings** next to the plugin.

It works straight away with these limits:

| | Per minute | Per hour |
|---|---|---|
| Guests | 60 | 1000 |
| Free accounts | 120 | 3000 |
| Paid accounts | 240 | 6000 |

To see the two pages yourself, use a private window, because staff are never limited. Click **Switch it on for an hour** for the browser check, or set the guest limit to 5 for a moment for the "Slow down" page.

### Behind Cloudflare or another proxy

Set up the trusted proxy in Fyuhls first, under **Configuration, Security**. Without it, all visitors seem to have the same address. The plugin notices this, warns you on its settings page, and limits nobody until it is fixed.

### Upgrade

Fyuhls does not let you upload a plugin that is already there. Replace the files in `src/Plugin/RateLimit` with the new ones instead, for example by SFTP. Your settings stay. Do not uninstall first, because that removes the settings and the log.

## What is never limited

- Staff, and the addresses you add in the settings
- Payment messages, the API, uploads, thumbnails, and files such as styles, scripts and icons
- Downloads (`/download/`), because download programs ask for the same file many times. You can change this in the settings
- Cron, which does not go through the website

If something goes wrong inside the plugin, the visitor is let through and the error is written to the Fyuhls log.

## Privacy

- Guests are counted under a keyed hash of their address, not the address itself.
- The address of somebody who is blocked or logged is stored encrypted, with the encryption of Fyuhls, so you can see it in the admin panel.
- The log is kept for 30 days. You can change that, or turn the log off.
- Visitors get one cookie, `rate_limit_pass`. It only says until when they do not need the browser check.

## What it cannot do

The plugin runs in PHP, so every blocked request still reaches your server. It helps against scrapers and bots, not against a large attack on the network. For that you need a firewall or a service such as Cloudflare in front of your site.

## Uninstall

Deactivate the plugin and click **Uninstall** in **Admin, Plugins**. This removes its files, tables and settings.

If you ever lock yourself out, rename the folder `src/Plugin/RateLimit`. Fyuhls then skips the plugin.

## For developers

- `python build.py` makes the ZIP in `dist`.
- `php tests/run.php /path/to/fyuhls --this-is-a-test-copy` runs the tests. They empty the plugin's counters and log, so use a test copy, never a live site.

## License

[MIT](LICENSE). Not made by the authors of Fyuhls.
