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

- Built-in login with bcrypt password hashes, HTTPS-only `Secure`,
  `HttpOnly`, `SameSite=Strict` session cookies, session rotation and expiry,
  server-side login throttling, and CSRF checks on POST requests.
- CLI account creation, password reset and deletion, with an optional
  `admin` bootstrap account requiring a password change before data access.
  No public registration. Password resets and account deletion
  revoke existing sessions on their next request.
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
issue has been found**. HTTPS, account provisioning, OSSEC permissions, web-server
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
- PHP's `session`, `json` and password-hashing support, and private account
  and session storage provisioned before first use.
- A web server configured for HTTPS. The PHP built-in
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
4. Provision built-in login as described below. Configure the web server to
   block direct access to hidden files and directories, `site/`, `lib/`,
   `tests/`, `bin/`, `setup.sh`,
   configuration files and other non-public files. Serve only the application
   entry point and the CSS, images and JavaScript it needs.
5. Grant the web-server account only the OSSEC read permissions it needs,
   including directory traversal permissions. SELinux or other mandatory
   access controls may need additional policy. Do not make the OSSEC data or
   cache world-writable.
6. Verify authentication, access restrictions, OSSEC log access, the
   dashboard and a search before putting the installation into service.

### Built-in login and accounts

All application pages require a login. The application refuses plain HTTP,
and refuses access if account or session storage is missing, unsafe or
unreadable. The bootstrap account is **`admin`**, with the initial password
**`changemeasap`**. It cannot view OSSEC data until that password is replaced.
There is no public registration or unauthenticated password reset. Every account currently has the same access to
the read-only UI; accounts do not grant OSSEC administration privileges.

Provision separate private directories outside the document root. On a
Debian/Apache deployment using `www-data`, for example:

```sh
sudo install -d -o www-data -g www-data -m 2700 /var/lib/ossec-wui/auth
sudo install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state
sudo install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state/sessions
sudo php bin/manage-users.php init
```

Sign in as **admin / changemeasap** over HTTPS. The first screen requires
a different password of 12 to 72 bytes, then signs you out so you can log
in with the new password. The default cannot be used again after replacement.
`init` refuses to overwrite an existing account file, so upgrading or
rebuilding never resets a changed password. Missing storage does not cause
the application to silently recreate a default account.

**These bootstrap credentials are public. Keep a new installation private
until you replace them; any reachable client could claim an uninitialized
installation.** To avoid that bootstrap window entirely, use
`sudo php bin/manage-users.php set admin` with a unique password instead of
`init`. This skips the first-login change screen.

The account tool prompts for a password and confirmation without echoing
them when using `set`. Choose a unique password between 12 and 72 **bytes**. Passwords are
hashed with bcrypt at cost 12. The setgid account directory preserves the
`www-data` group on new account files. The web-server account needs read
access to the account file (`0640`) and its lock (`0660`).
The web server must be able to write the private account directory to
complete the forced bootstrap password change. The account file is replaced
atomically under a shared CLI/web lock. The account directory must not be
group-writable or accessible to others;
the state and sessions directories must be `0700`. Adapt owners and groups
for your server.

Use the same command to reset a password, or delete an account:

```sh
sudo php bin/manage-users.php set marcus
sudo php bin/manage-users.php delete old-user
```

For automation, `set USERNAME --password-stdin` reads one password line
from stdin. Supply it from a secret manager or protected input, **not** a
command-line password, committed file or shell-history literal.
Existing Apache Basic Auth accounts are not imported automatically.
[`setup.sh`](./setup.sh) is optional legacy Basic Auth setup; it does not
provision built-in accounts. Keeping it adds a second authentication layer.

Sessions use a browser-session `__Host-ossec_session` cookie, are renewed
on login, expire after 30 minutes of inactivity or eight hours total, and
are invalidated by logout, account deletion or password reset. Sign out uses
a CSRF-protected POST. Search, pagination, statistics and integrity forms
also require CSRF tokens. Pages containing login or OSSEC data are sent
with `Cache-Control: no-store`.

Login attempts are limited server-side to 10 per source IP and 10 per
username within 15 minutes, plus 100 globally in that window, including
successful attempts. Changing browsers does not reset those counters.
Failures return a generic message. Behind a proxy, the source IP is the
proxy's address, so its clients share that IP limit. A locked-out username
can be deliberately targeted; restrict network access as well. Authentication
errors and outcomes go to the PHP server log without passwords or cookies.

### HTTPS reverse proxies

Use HTTPS directly, or terminate TLS at a trusted reverse proxy.
`X-Forwarded-Proto` is **not trusted by default**. For TLS termination set
`OSSEC_AUTH_TRUSTED_PROXIES` to an explicit comma-separated list of the
proxy IP addresses **as seen by PHP in `REMOTE_ADDR`**, and make the proxy
overwrite `X-Forwarded-Proto` with `https` for HTTPS traffic. Do not trust
arbitrary clients, whole networks, user-controlled forwarding headers or
use forwarded-for headers to bypass throttling.

Restrict the HTTP backend so only that proxy can reach it. A Docker
loopback port binding and a host reverse proxy can be suitable, but check
the actual source address Docker presents. Direct HTTP browsing of the
backend will be refused; there is no insecure-cookie fallback. Tailscale
network encryption alone does not make an `http://` browser URL HTTPS.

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

### Example Dockerfile

The following is a starting point for an existing Docker deployment. It uses
PHP 8.5 rather than the unsupported PHP 7.4 and creates a private search
cache. It also prepares authentication directories and blocks private
application paths. Save it as `Dockerfile` in the repository root:

```dockerfile
FROM php:8.5-apache

ARG OSSEC_GID=999
ARG TZ=America/Chicago

ENV OSSEC_DIR=/var/ossec/data \
    TZ=${TZ}

RUN groupadd -g "${OSSEC_GID}" ossec \
    && usermod -aG ossec www-data \
    && printf 'date.timezone = %s\n' "${TZ}" > /usr/local/etc/php/conf.d/timezone.ini \
    && install -d -o www-data -g www-data -m 0700 /var/cache/ossec-wui \
    && install -d -o www-data -g www-data -m 2700 /var/lib/ossec-wui/auth \
    && install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state \
    && install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state/sessions

RUN printf '%s\n' \
    '<DirectoryMatch "^/var/www/html/(lib|site|tests|bin)(/|$)">' \
    'Require all denied' '</DirectoryMatch>' \
    '<DirectoryMatch "/\.git(/|$)">' 'Require all denied' '</DirectoryMatch>' \
    '<FilesMatch "(^\.|\.sh$|^ossec_conf\.php$|^htaccess_def\.txt$)">' \
    'Require all denied' '</FilesMatch>' \
    > /etc/apache2/conf-available/ossec-wui.conf \
    && a2enconf ossec-wui

COPY . /var/www/html/

RUN php /var/www/html/bin/manage-users.php init

EXPOSE 80
```

Add a `.dockerignore` before building to avoid copying local repository
metadata, credentials, old caches or test files into the image:

```dockerignore
.git
.htaccess
.htpasswd
.env
.env.*
*.key
*.pem
tmp
tests
users.json
login-attempts.json
```

Review the build context for any other sensitive files before building.
Build the image, overriding the group ID or timezone as needed:

```sh
docker build --build-arg OSSEC_GID=999 --build-arg TZ=America/Chicago -t ossec-decade .
```

`OSSEC_GID` must be the numeric GID that grants access to the mounted OSSEC
data, and it must be unused in the base image for `groupadd` to succeed.
If that GID already exists in the image, inspect the existing group and adapt
the Dockerfile deliberately; do not blindly add `www-data` to a privileged
group. Bind-mount the actual OSSEC data root at `/var/ossec/data`, preferably
read-only, and adjust `OSSEC_DIR` if your container path differs.

The Apache worker, `www-data` in this image, needs read access to
`$OSSEC_DIR/queue/syscheck`, `$OSSEC_DIR/queue/agent-info` and
`$OSSEC_DIR/logs/alerts`, plus search/traversal permission on their parent
directories. Other views may require access to `$OSSEC_DIR/stats` and
firewall logs. Matching the group ID or mounting data read-only does not by
itself grant access: verify file permissions, container UID/GID mappings and
SELinux labels on the target host.

Persist `/var/lib/ossec-wui/auth` and `/var/lib/ossec-wui/state` in
**separate named volumes**, not the read-only OSSEC data volume. New Docker
named volumes copy the image's directory contents and permissions; verify
them, particularly for existing volumes or bind mounts. Authentication
state must survive requests, and account data must survive image rebuilds.
The example image initializes only the public bootstrap account. Never
bake real passwords or customized account files into an image. Once
initialized, the persisted account volume preserves changed credentials.

A fresh named account volume gets the image's bootstrap account. Sign in
as **admin / changemeasap** and immediately replace the password.
An existing or empty bind mount hides image contents; initialize it
deliberately in a container named `ossec-wui`:

```sh
docker exec -u root ossec-wui php /var/www/html/bin/manage-users.php init
```

Reset or delete accounts with the same CLI in the running container.
The account volume must be writable for the forced first password change.
It can be mounted read-only after bootstrap if account changes are then
performed through a maintenance container sharing the volume. Do not
loosen directory permissions to make another container user writable.

**This example does not configure HTTPS.** Put the container behind HTTPS, configure trusted proxy
addresses if applicable, and verify the account storage and access
restrictions before exposing it. Do not publish the HTTP backend directly
to the Internet. The existing PHP 7.4 container must be rebuilt using a
supported PHP version to run this fork.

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
- Provision built-in accounts and persistent authentication volumes before
  switching containers. Otherwise the new version will refuse access.

## Configuration

| Setting | Default | Purpose |
| --- | --- | --- |
| `OSSEC_DIR` / `$ossec_dir` | `/var/ossec` | OSSEC data root used to find `logs/`, `queue/` and `stats/`. |
| `OSSEC_CACHE_DIR` / `$ossec_cache_dir` | `/var/cache/ossec-wui` | Private directory for rendered search-result pages. |
| `OSSEC_AUTH_FILE` | `/var/lib/ossec-wui/auth/users.json` | Private, administrator-managed password-hash file outside the document root. |
| `OSSEC_AUTH_STATE_DIR` | `/var/lib/ossec-wui/state` | Private writable login-throttle and session storage; requires a `sessions/` subdirectory. |
| `OSSEC_AUTH_TRUSTED_PROXIES` | empty | Exact proxy IPs permitted to assert HTTPS using `X-Forwarded-Proto`. |
| `$ossec_max_alerts_per_page` | `1000` | Default alert search page size. |
| `$ossec_search_level` | `7` | Default minimum alert level. |
| `$ossec_search_time` | `14400` | Default search lookback in seconds. |
| `$ossec_refresh_time` | `90` | Default real-time search refresh interval in seconds. |

Set the PHP variables in [`ossec_conf.php`](./ossec_conf.php). Environment
variables configure the directory and authentication paths; ensure they are actually passed
to the web-server PHP process, not just set in an interactive shell.

## Using the UI

- **Main** shows agents, recent integrity changes, recent alerts and an
  alert-level reference that stays visible while scrolling on desktop. The
  guide can be collapsed, hidden and reopened.
- **Search** supports historical alerts and real-time monitoring. Filters
  include level, category, log format, message, source IP, user, location and
  rule ID. See [README.search](./README.search) for filter examples.
- **Integrity checking** shows recent changes and can display an agent's
  integrity database.
- **Active response** provides browser-local drafts for individual agents
  and machine groups, including desired enabled/disabled state, minimum
  alert level and candidate response. See the limitations below.
- **Stats** shows daily and monthly OSSEC totals.
- The legacy firewall search is available at `index.php?f=sf`; it is not in
  the main navigation.

Alert and firewall searches accept date ranges of at most 366 days. Historical
alert and firewall logs may be read from plain or gzip-compressed archives.
Available views depend on the files OSSEC actually produces and the
permissions granted to the web-server user.

### Active response drafts

The Active response tab is a **planning scaffold, not a management
interface**. Saving or deleting a draft does not change OSSEC, enable or
disable a node, apply a threshold, execute a response, or show live
active-response status. Drafts are stored in the browser's local storage,
are accessible to other users of that browser profile, and are not shared
with other browsers or OSSEC. Clearing browser data removes them. Agent
names and addresses from `queue/agent-info` identify drafts; changes to
either can make a previous draft inaccessible. The manager is not listed as
an agent. An agent absent from inventory remains in a saved group as an
unavailable entry until explicitly deselected or the group is deleted.
Group and individual policies are independent drafts, with no inheritance
or conflict resolution.

The response choices are examples, not proof that those commands exist or
are configured in your installation. OSSEC's minimum alert level matches
that level and higher. OSSEC's agent-local
`<client><disable-active-response>` switch affects response execution on
that agent, while a manager-side `<active-response><disabled>` setting
disables an individual response binding. A manager's `defined-agent`
location selects the agent executing a response, not the source of the
alert. This UI does not translate its group or per-node drafts into OSSEC
configuration.

Actual management requires a separately designed integration with
authorization for management operations, audit logging, secure manager and
agent access, and verification of the deployed state. Built-in login and
CSRF protection provide a foundation, **not live response controls**. Until
such an integration exists, follow the
[OSSEC active-response documentation](https://www.ossec.net/docs/docs/syntax/head_ossec_config.active-response.html)
and manage OSSEC through your established administrative process.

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
php tests/auth.php
node tests/active-response.js
```

The suite creates temporary fixture data; it does not require a live OSSEC
installation. It exercises page rendering, escaping, alert and firewall
searches, pagination, compressed logs, date boundaries, integrity data and
browser-local active-response draft persistence. The draft checks require
Node.js; the PHP checks do not.
Authentication checks require PHP's `curl` extension and exercise a
temporary loopback HTTP server with an explicitly trusted simulated HTTPS
proxy, account management, session cookies, CSRF, expiry and throttling.
The [CI workflow](./.github/workflows/php.yml) also runs PHP syntax checks
and the suite across its configured PHP version matrix. Production
authentication and permissions must still be verified on the target server.

## License and credits

See [LICENSE](./LICENSE) for the GPL version 3 license and
[CONTRIB](./CONTRIB) for original contributor acknowledgments. The legacy
project includes work by Daniel B. Cid, Chris Abernethy, Trend Micro and
other OSSEC contributors; this community fork is maintained by
**hackerseraph**.
