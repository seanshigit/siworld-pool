#!/bin/sh
set -eu

[ "$(id -u)" = 0 ] && [ -n "${SIWORLD_POOL_EXPECTED_HOST:-}" ] &&
    [ "$(hostname)" = "$SIWORLD_POOL_EXPECTED_HOST" ] || exit 1
[ "$#" -eq 1 ]
release=$1
case "$release" in /opt/siworld-pool/releases/*) ;; *) exit 2 ;; esac
[ "$(readlink -f /opt/siworld-pool/current)" = "$release" ]
host=siworld-pool.192-238-240-212.sslip.io
curl --silent --show-error --fail --max-time 5 http://127.0.0.1:3834/healthz
[ "$(systemctl is-active caddy)" = active ]
[ "$(systemctl is-active siworld-pool-node)" = active ]
[ "$(systemctl is-active siworld-pool-gateway)" = active ]
curl --silent --show-error --fail --max-time 5 http://127.0.0.1:3836/v1/fee >/dev/null

config=/etc/caddy/Caddyfile
site=/etc/caddy/siworld-pool/site.caddy
include="import $site"
[ ! -L "$config" ] && [ ! -e "$site" ] && [ ! -L "$site" ]
if grep -Fq "$include" "$config" || grep -Fq "$host" "$config"; then
    printf '%s\n' 'The selected Caddy route already exists.' >&2
    exit 1
fi

umask 077
previous=$(sha256sum "$config" | awk '{print $1}')
install -d -m 700 /opt/siworld-pool/rollback
backup=/opt/siworld-pool/rollback/Caddyfile.before-siworld-pool
[ ! -e "$backup" ]
install -m 600 "$config" "$backup"
install -d -m 755 /etc/caddy/siworld-pool
install -m 644 "$release/deploy/site.caddy" "$site"
pending=$(mktemp /etc/caddy/.siworld-pool-caddyfile.XXXXXX)
trap 'rm -f "$pending"' EXIT
cp -p "$config" "$pending"
printf '\n%s\n' "$include" >> "$pending"
/usr/bin/caddy validate --config "$pending" --adapter caddyfile
[ "$(sha256sum "$config" | awk '{print $1}')" = "$previous" ]
installed=$(sha256sum "$pending" | awk '{print $1}')
mv -f "$pending" "$config"
if ! systemctl reload caddy; then
    if [ "$(sha256sum "$config" | awk '{print $1}')" = "$installed" ]; then
        cp -p "$config" "$pending"
        cat "$backup" > "$pending"
        mv -f "$pending" "$config"
        systemctl reload caddy
    fi
    exit 1
fi
printf 'Published Caddy route for %s\n' "$host"
