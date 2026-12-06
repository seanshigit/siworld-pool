#!/bin/sh
set -eu

[ "$(id -u)" = 0 ] && [ -n "${SIWORLD_POOL_EXPECTED_HOST:-}" ] &&
    [ "$(hostname)" = "$SIWORLD_POOL_EXPECTED_HOST" ] || exit 1
[ "$#" -eq 3 ]
build=$1
release=$2
image=$3
[ -d "$build" ] && [ "$(realpath -e -- "$build")" = "$build" ] || exit 2
case "$release" in /opt/siworld-pool/releases/*) ;; *) exit 2 ;; esac
printf '%s\n' "$image" | grep -Eq '^nginx@sha256:[0-9a-f]{64}$'
[ "$(readlink -f /opt/siworld-pool/current)" = "$release" ]
[ -f "$build/source.tar.gz" ]
[ -f "$release/deploy/nginx.conf" ]
[ ! -e /srv/siworld-pool/public ]
if docker container inspect siworld-pool-edge >/dev/null 2>&1; then
    printf '%s\n' 'The pool edge container already exists.' >&2
    exit 1
fi

install -d -m 0755 /srv/siworld-pool
staging=$(mktemp -d /srv/siworld-pool/.staging.XXXXXX)
trap 'rmdir "$staging" 2>/dev/null || true' EXIT
mkdir -m 0755 "$staging/public" "$staging/siworld-pool-miner-linux-amd64"
miner=$staging/siworld-pool-miner-linux-amd64
install -m 755 "$release/bin/siworld-pool-hash" "$miner/siworld-pool-hash"
install -m 755 "$release/deploy/start-miner.sh" "$miner/start.sh"
install -m 644 "$release/mine.py" "$release/pool.py" "$release/fees.py" "$build/src/LICENSE" "$miner/"
install -m 644 "$build/src/NOTICE" "$miner/NOTICE"
install -m 644 "$build/src/crates/randomx-pow/vendor/randomx/LICENSE" "$miner/LICENSE-RANDOMX"
(
    cd "$miner"
    sha256sum start.sh mine.py pool.py fees.py siworld-pool-hash LICENSE NOTICE LICENSE-RANDOMX > SHA256SUMS
)
tar -C "$staging" -czf "$staging/public/siworld-pool-miner-linux-amd64.tar.gz" siworld-pool-miner-linux-amd64
install -m 644 "$release/deploy/index.html" "$staging/public/index.html"
install -m 644 "$release/deploy/pool-hero.webp" "$staging/public/pool-hero.webp"
install -m 644 "$build/source.tar.gz" "$staging/public/source.tar.gz"
docker run --rm --network none \
    --volume "$release/deploy/nginx.conf:/etc/nginx/nginx.conf:ro" \
    --volume "$staging/public:/srv/siworld-pool/public:ro" \
    --entrypoint /usr/sbin/nginx "$image" -t
mv "$staging/public" /srv/siworld-pool/public
rm -f "$miner/start.sh" "$miner/mine.py" "$miner/pool.py" "$miner/fees.py" "$miner/siworld-pool-hash" \
    "$miner/LICENSE" "$miner/NOTICE" "$miner/LICENSE-RANDOMX" "$miner/SHA256SUMS"
rmdir "$miner"

docker run -d --name siworld-pool-edge --restart unless-stopped --network host \
    --read-only --tmpfs /var/cache/nginx --tmpfs /var/run --tmpfs /tmp \
    --pids-limit 64 --memory 256m --cpus 1 \
    --security-opt no-new-privileges --log-opt max-size=5m --log-opt max-file=3 \
    --volume "$release/deploy/nginx.conf:/etc/nginx/nginx.conf:ro" \
    --volume /srv/siworld-pool/public:/srv/siworld-pool/public:ro \
    --entrypoint /usr/sbin/nginx "$image" -g 'daemon off;'
