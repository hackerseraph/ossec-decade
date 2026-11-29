# OSSEC Web UI - community fork

This fork brings the legacy OSSEC Web UI forward for current PHP while
keeping its familiar, lightweight interface. It reads an existing OSSEC
installation to show agents, alerts, integrity changes and statistics. It
does not install, configure or manage OSSEC itself.

The original OSSEC Web UI was deprecated upstream. This is a community fork
maintained by **hackerseraph**, building on the work of the original
authors and contributors.

## What changed in this fork

### PHP and maintainability

- Replaced PHP's removed curly-brace array/string offsets with supported
  syntax, replaced `time(0)` with `time()`, and updated the alert-list
  constructor for PHP 8.
- Added a regression suite and a GitHub Actions matrix configured for PHP
  8.3, 8.4, 8.5 and 8.6. The suite has also been run locally on PHP 8.3 and
  PHP 8.6.
- Added environment variables for the OSSEC data and search-cache paths.

### Security and deployment

- Escape displayed alert, agent, integrity and mapping data to reduce HTML
  injection risks from log contents.
- Use unpredictable search IDs and store rendered search results in a private
  cache outside the document root instead of the old world-writable `tmp/`
  directory.
- Reject array-valued request parameters and malformed search patterns, and
  send `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy`
  headers.
- Replace the old installer behavior that made `tmp/` world-writable and
  edited `/etc/group`. The Apache setup now creates a private cache and
  authentication configuration without changing OSSEC group membership.

These are targeted hardening changes, **not a guarantee that every security
issue has been found**. Authentication, HTTPS, OSSEC permissions, web-server
rules and deployment security remain the administrator's responsibility.

### Fixes and interface

- Corrected alert pagination counts, stored-result retrieval, empty searches,
  alert-list initialization and earliest-event tracking.
- Fixed firewall search filters, result counts and date handling across
  months. Alert, firewall and statistics archive iteration now follows local
  calendar days across daylight-saving changes.
- Fixed reading changes from small integrity databases, filtering ignored
  users from mappings, and handling truncated alert input.
- Kept the original OSSEC branding and navigation, with a restrained visual
  refresh, improved form and focus styling, and a mobile viewport.

## Requirements

- PHP **8.3 or later**, including the `filter` extension and `zlib` for
  compressed historical logs. Use a currently supported PHP release; see
  [PHP's supported versions](https://www.php.net/supported-versions.php).
- An existing OSSEC installation with data readable by the web-server user.
- A web server configured for authentication and HTTPS. The PHP built-in
  development server is **not** suitable for production.

This project reads OSSEC's filesystem data; it is not a replacement for the
OSSEC manager or a general-purpose log storage system.

## Installation

1. Deploy this fork to a web server on a trusted network. Protect access with
   HTTPS and authentication; do not expose the UI directly to the Internet.
2. Set the OSSEC data path and private cache path in
   [`ossec_conf.php`](./ossec_conf.php), or configure `OSSEC_DIR` and
   `OSSEC_CACHE_DIR` in the web-server environment.
3. Create the cache outside the document root. It must be owned and writable
   by the web-server account and inaccessible to other users, for example
   mode `0700`. Search results contain sensitive rendered log data.
4. Configure the web server to require authentication and block direct access
   to hidden files and directories, `site/`, `lib/`, `tests/`, `setup.sh`,
   configuration files and other non-public files. Serve only the application
   entry point and the CSS, images and JavaScript it needs.
5. Grant the web-server account only the OSSEC read permissions it needs,
   including directory traversal permissions. SELinux or other mandatory
   access controls may need additional policy. Do not make the OSSEC data or
   cache world-writable.
6. Verify authentication, access restrictions, OSSEC log access, the
   dashboard and a search before putting the installation into service.

### Apache 2.4 setup

[`setup.sh`](./setup.sh) can create Basic Auth configuration and the default
`/var/cache/ossec-wui` cache. Run it from a deployment checkout with
privileges to create the cache and set its ownership:

```sh
cd /path/to/ossec-decade
sudo ./setup.sh
```

Provide the web-server account and the UI username when prompted. The script
requires `htpasswd`; Apache needs `mod_auth_basic`, `mod_authn_file`,
`mod_authz_core`, `mod_authz_user` and `mod_alias`, plus appropriate
`AllowOverride` permissions. Use HTTPS with Basic Auth. The generated
password file is readable by the web server's primary group, so restrict
that group's membership.

The script refuses to overwrite an existing `.htaccess` or `.htpasswd`. If
the default cache already exists, it leaves it unchanged: verify its owner
and permissions yourself. The script always sets up the default cache path;
if you configure a different `OSSEC_CACHE_DIR`, provision that directory
separately. For other web servers, configure equivalent access controls
manually.

### Upgrading an older installation

- Deploy the updated fork rather than assuming an existing checkout or
  container image has changed. Back up your existing configuration first.
- Configure and provision the private cache before using search. Results
  older than 30 minutes are cleaned up when the application's cleanup runs;
  this is not a scheduled deletion or secure-erasure guarantee.
- Review old server rules. After checking whether it contains data you need,
  remove the legacy world-writable `tmp/` directory; the new cache does not
  use it.
- Recheck web-server authentication and OSSEC file access after upgrading.

## Configuration

| Setting | Default | Purpose |
| --- | --- | --- |
| `OSSEC_DIR` / `$ossec_dir` | `/var/ossec` | OSSEC data root used to find `logs/`, `queue/` and `stats/`. |
| `OSSEC_CACHE_DIR` / `$ossec_cache_dir` | `/var/cache/ossec-wui` | Private directory for rendered search-result pages. |
| `$ossec_max_alerts_per_page` | `1000` | Default alert search page size. |
| `$ossec_search_level` | `7` | Default minimum alert level. |
| `$ossec_search_time` | `14400` | Default search lookback in seconds. |
| `$ossec_refresh_time` | `90` | Default real-time search refresh interval in seconds. |

Set the PHP variables in [`ossec_conf.php`](./ossec_conf.php). Environment
variables override the two directory paths; ensure they are actually passed
to the web-server PHP process, not just set in an interactive shell.

## Using the UI

- **Main** shows agents, recent integrity changes and recent alerts.
- **Search** supports historical alerts and real-time monitoring. Filters
  include level, category, log format, message, source IP, user, location and
  rule ID. See [README.search](./README.search) for filter examples.
- **Integrity checking** shows recent changes and can display an agent's
  integrity database.
- **Stats** shows daily and monthly OSSEC totals.
- The legacy firewall search is available at `index.php?f=sf`; it is not in
  the main navigation.

Alert and firewall searches accept date ranges of at most 366 days. Historical
alert and firewall logs may be read from plain or gzip-compressed archives.
Available views depend on the files OSSEC actually produces and the
permissions granted to the web-server user.

## Troubleshooting

### `time() expects exactly 0 parameters`

The fork replaces the old `time(0)` calls. If this warning persists, the
running application is still using older PHP files. Check the actual
deployment path or container image, deploy this revision, and restart or
rebuild the relevant service as appropriate.

### `Permission denied` opening `alerts.log`

Check that `OSSEC_DIR` points to the OSSEC data root **as seen by PHP**. For
example, if the log is `/var/ossec/data/logs/alerts/alerts.log` inside a
container, the data root is `/var/ossec/data`, not `/var/ossec`. The
web-server user needs permission to traverse each parent directory and read
the log; an OSSEC group or a narrowly scoped ACL may be suitable. Mount the
data read-only where appropriate, but note that a read-only mount does not
grant read permission. Do not make the files world-readable or world-writable
as a shortcut.

For containers, inspect the mounted path and test access using the actual
web-server UID/GID inside the container. Container and host numeric IDs,
mount options and SELinux labels can all affect access. This repository does
not include a Dockerfile or Compose configuration, so adapt your existing
deployment and rebuild it separately when needed.

### Search results cannot be stored

Confirm that the configured cache directory exists, is outside the document
root, is private and is writable by the PHP/web-server user. Check the server
logs for the reported error. A writable OSSEC directory is not a substitute
for a configured search cache.

## Tests

Run the dependency-free regression suite from the repository root:

```sh
php tests/run.php
```

The suite creates temporary fixture data; it does not require a live OSSEC
installation. It exercises page rendering, escaping, alert and firewall
searches, pagination, compressed logs, date boundaries and integrity data.
The [CI workflow](./.github/workflows/php.yml) also runs PHP syntax checks
and the suite across its configured PHP version matrix. Production
authentication and permissions must still be verified on the target server.

## License and credits

See [LICENSE](./LICENSE) for the GPL version 3 license and
[CONTRIB](./CONTRIB) for original contributor acknowledgments. The legacy
project includes work by Daniel B. Cid, Chris Abernethy, Trend Micro and
other OSSEC contributors; this community fork is maintained by
**hackerseraph**.
