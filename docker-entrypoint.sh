#!/usr/bin/env bash
set -e
install -d -o www-data -g www-data -m 2700 /var/lib/ossec-wui/auth
install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state
install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state/sessions
install -d -o www-data -g www-data -m 0700 /var/cache/ossec-wui
if [ ! -f /var/lib/ossec-wui/auth/users.json ]; then
  php /var/www/html/bin/manage-users.php init
  chown www-data:www-data /var/lib/ossec-wui/auth/users.json
fi
exec docker-php-entrypoint "$@"
