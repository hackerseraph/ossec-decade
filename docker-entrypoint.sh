#!/usr/bin/env bash
set -euo pipefail
install -d -o www-data -g www-data -m 2700 /var/lib/ossec-wui/auth
install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state
install -d -o www-data -g www-data -m 0700 /var/lib/ossec-wui/state/sessions
install -d -o www-data -g www-data -m 0700 /var/cache/ossec-wui
install -d -o root -g root -m 0700 /var/lib/ossec-wui/tls
key=/var/lib/ossec-wui/tls/server.key
cert=/var/lib/ossec-wui/tls/server.crt
if [ ! -e "$key" ] && [ ! -e "$cert" ]; then
  tls_name=${OSSEC_TLS_NAME:-localhost}
  if [[ ! "$tls_name" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ ]] ||
     [[ "$tls_name" == *..* || "$tls_name" == *. || "$tls_name" == *- ]]; then
    echo "Invalid OSSEC_TLS_NAME; use a DNS name or IPv4 address." >&2
    exit 1
  fi
  san_type=DNS
  if [[ "$tls_name" =~ ^[0-9.]+$ ]]; then san_type=IP; fi
  umask 077
  key_tmp=$(mktemp /var/lib/ossec-wui/tls/.key.XXXXXXXX)
  trap 'rm -f -- "$key_tmp" "${cert_tmp:-}"' EXIT
  cert_tmp=$(mktemp /var/lib/ossec-wui/tls/.cert.XXXXXXXX)
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout "$key_tmp" -out "$cert_tmp" -subj "/CN=ossec-wui" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,${san_type}:${tls_name}"
  mv "$key_tmp" "$key"
  mv "$cert_tmp" "$cert"
  trap - EXIT
elif [ ! -s "$key" ] || [ ! -s "$cert" ]; then
  echo "TLS key and certificate must both exist and be nonempty; refusing to overwrite either." >&2
  exit 1
fi
key_public=$(openssl pkey -in "$key" -pubout -outform DER | openssl dgst -sha256)
cert_public=$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256)
if [ "$key_public" != "$cert_public" ]; then
  echo "TLS certificate and private key do not match." >&2
  exit 1
fi
if [ ! -f /var/lib/ossec-wui/auth/users.json ]; then
  echo "No account is configured; initialize admin with bin/manage-users.php init before using the UI." >&2
fi
exec docker-php-entrypoint "$@"
