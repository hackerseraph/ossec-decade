#!/bin/sh
set -eu

cd "$(dirname "$0")"
root=$(pwd -P)
cache=/var/cache/ossec-wui

if ! command -v htpasswd >/dev/null 2>&1; then
    echo "ERROR: Install Apache's htpasswd utility before running setup." >&2
    exit 1
fi
if [ -e .htaccess ] || [ -e .htpasswd ]; then
    echo "ERROR: Existing .htaccess or .htpasswd found; configure the installation manually to avoid overwriting it." >&2
    exit 1
fi
printf 'Web server user (for example www-data): '
read -r web_user
if ! id "$web_user" >/dev/null 2>&1; then
    echo "ERROR: Web server user does not exist." >&2
    exit 1
fi
printf 'Web UI username: '
read -r username
if [ -z "$username" ]; then
    echo "ERROR: A username is required." >&2
    exit 1
fi
if [ ! -d "$cache" ]; then
    mkdir "$cache"
    chmod 700 "$cache"
    chown "$web_user" "$cache"
else
    echo "Existing $cache retained; ensure it is private and writable by $web_user."
fi

umask 077
htpasswd -c "$root/.htpasswd" "$username"
chgrp "$(id -gn "$web_user")" "$root/.htpasswd"
chmod 640 "$root/.htpasswd"
{
    printf 'AuthUserFile "%s/.htpasswd"\n' "$root"
    cat htaccess_def.txt
} > .htaccess
chmod 644 .htaccess

echo "Setup complete. Ensure Apache allows .htaccess overrides and uses HTTPS."
echo "Grant $web_user read access to the required OSSEC data and restart the web server."
