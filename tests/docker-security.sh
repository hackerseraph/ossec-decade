#!/usr/bin/env bash
set -euo pipefail

image=${1:?Provide the image to test}
suffix=$(openssl rand -hex 8)
first="ossec-wui-security-first-$suffix"
second="ossec-wui-security-second-$suffix"
recreated="ossec-wui-security-recreated-$suffix"
proxy="ossec-wui-security-proxy-$suffix"
volume="ossec-wui-security-tls-$suffix"
incomplete="ossec-wui-security-incomplete-$suffix"

cleanup() {
  for container in "$first" "$second" "$recreated" "$proxy"; do
    if docker inspect "$container" >/dev/null 2>&1; then
      docker rm -f "$container" >/dev/null
    fi
  done
  for name in "$volume" "$incomplete"; do
    if docker volume inspect "$name" >/dev/null 2>&1; then
      docker volume rm "$name" >/dev/null
    fi
  done
}
trap cleanup EXIT

docker run --rm --entrypoint sh "$image" -c \
  'test ! -e /var/lib/ossec-wui/tls/server.key && test ! -e /var/lib/ossec-wui/auth/users.json && test ! -e /var/www/html/.git'
docker volume create "$volume" >/dev/null
docker volume create "$incomplete" >/dev/null
docker run -d --name "$first" --network none -v "$volume:/var/lib/ossec-wui/tls" \
  -e OSSEC_TLS_NAME=test.example "$image" >/dev/null
docker run -d --name "$second" --network none "$image" >/dev/null

for container in "$first" "$second"; do
  ready=false
  for attempt in {1..60}; do
    if docker exec "$container" test -s /var/lib/ossec-wui/tls/server.crt 2>/dev/null; then
      ready=true
      break
    fi
    sleep 1
  done
  if [ "$ready" != true ]; then
    docker logs "$container" >&2
    echo "Container did not initialize TLS." >&2
    exit 1
  fi
done

fingerprint() {
  docker exec "$1" openssl x509 -in /var/lib/ossec-wui/tls/server.crt -noout -fingerprint -sha256
}
original=$(fingerprint "$first")
test "$original" != "$(fingerprint "$second")"
docker exec "$first" sh -c 'test "$(stat -c "%a:%u" /var/lib/ossec-wui/tls/server.key)" = 600:0'
docker exec "$first" openssl x509 -in /var/lib/ossec-wui/tls/server.crt -noout -ext subjectAltName | grep -q 'DNS:test.example'
docker exec "$first" test ! -f /var/lib/ossec-wui/auth/users.json

status=''
for attempt in {1..30}; do
  status=$(docker exec "$first" curl -ks -o /dev/null -w '%{http_code}' https://127.0.0.1/index.php?f=login || :)
  if [ "$status" = 503 ]; then break; fi
  sleep 1
done
if [ "$status" != 503 ]; then
  docker logs "$first" >&2
  echo "Unprovisioned login returned $status instead of 503." >&2
  exit 1
fi
printf '%s\n' 'unique-test-only-password' |
  docker exec -i -u www-data "$first" php /var/www/html/bin/manage-users.php init --password-stdin
test "$(docker exec "$first" curl -ks -o /dev/null -w '%{http_code}' https://127.0.0.1/index.php?f=login)" = 200
docker rm -f "$first" >/dev/null

docker run -d --name "$recreated" --network none -v "$volume:/var/lib/ossec-wui/tls" "$image" >/dev/null
for attempt in {1..30}; do
  if docker exec "$recreated" test -s /var/lib/ossec-wui/tls/server.crt 2>/dev/null; then break; fi
  sleep 1
done
test "$original" = "$(fingerprint "$recreated")"
docker rm -f "$recreated" >/dev/null
docker exec "$second" cat /var/lib/ossec-wui/tls/server.crt |
  docker run --rm -i --entrypoint sh -v "$volume:/var/lib/ossec-wui/tls" "$image" \
    -c 'cat > /var/lib/ossec-wui/tls/server.crt'
if output=$(docker run --rm -v "$volume:/var/lib/ossec-wui/tls" "$image" 2>&1); then
  echo "A mismatched TLS key pair must prevent startup." >&2
  exit 1
fi
if [[ "$output" != *"TLS certificate and private key do not match"* ]]; then
  echo "Unexpected startup failure: $output" >&2
  exit 1
fi

docker run --rm --entrypoint sh -v "$incomplete:/var/lib/ossec-wui/tls" "$image" \
  -c 'printf incomplete > /var/lib/ossec-wui/tls/server.key'
if output=$(docker run --rm -v "$incomplete:/var/lib/ossec-wui/tls" "$image" 2>&1); then
  echo "An incomplete TLS key pair must prevent startup." >&2
  exit 1
fi
if [[ "$output" != *"TLS key and certificate must both exist"* ]]; then
  echo "Unexpected startup failure: $output" >&2
  exit 1
fi
docker run --rm --entrypoint sh -v "$incomplete:/var/lib/ossec-wui/tls" "$image" \
  -c 'test "$(cat /var/lib/ossec-wui/tls/server.key)" = incomplete && test ! -e /var/lib/ossec-wui/tls/server.crt'
if [ "$#" -ge 2 ]; then
  proxy_image=$2
  docker run --rm --entrypoint sh "$proxy_image" -c \
    'test ! -e /var/lib/ossec-wui/auth/users.json && test ! -e /var/www/html/.git'
  docker run -d --name "$proxy" --network none \
    -e OSSEC_AUTH_TRUSTED_PROXIES=127.0.0.1 "$proxy_image" >/dev/null
  status=''
  for attempt in {1..30}; do
    status=$(docker exec "$proxy" curl -s -o /dev/null -w '%{http_code}' \
      -H 'X-Forwarded-Proto: https' http://127.0.0.1/index.php?f=login || :)
    if [ "$status" = 503 ]; then break; fi
    sleep 1
  done
  if [ "$status" != 503 ]; then
    docker logs "$proxy" >&2
    echo "Unprovisioned proxy image returned $status instead of 503." >&2
    exit 1
  fi
  test "$(docker exec "$proxy" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/index.php?f=login)" = 426
  printf '%s\n' 'unique-test-only-password' |
    docker exec -i -u www-data "$proxy" php /var/www/html/bin/manage-users.php init --password-stdin
  test "$(docker exec "$proxy" curl -s -o /dev/null -w '%{http_code}' \
    -H 'X-Forwarded-Proto: https' http://127.0.0.1/index.php?f=login)" = 200
fi
echo "Docker provisioning and TLS checks passed."
