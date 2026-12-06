#!/bin/sh
set -eu

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 3 ] || fail "Usage: install-private.sh ABSOLUTE_RUNTIME_BUNDLE ABSOLUTE_BUILD_STAGE RELEASE_ID"
[ "$(id -u)" = 0 ] && [ -n "${SIWORLD_POOL_EXPECTED_HOST:-}" ] &&
    [ "$(hostname)" = "$SIWORLD_POOL_EXPECTED_HOST" ] ||
    fail "Run as root and set SIWORLD_POOL_EXPECTED_HOST to the target hostname."
bundle=$1
build=$2
id=$3
printf '%s\n' "$id" | grep -Eq '^[0-9a-f]{40}$' || fail "Invalid release ID."
[ "${#id}" -eq 40 ] || fail "Invalid release ID."
for directory in "$bundle" "$build" "$bundle/deploy"; do
    [ -d "$directory" ] && [ "$(realpath -e -- "$directory")" = "$directory" ] ||
        fail "Input directories must use canonical absolute paths."
done

user=siworldpool
base=/opt/siworld-pool
release=$base/releases/$id
state=/var/lib/siworld-pool
node=$state/node
ipc=$state/ipc
genesis=38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068
genesis_sha=72e23f7f1e2dbd43174d3abb8e3db93a76188adab5d68ef797e9aa84486b228d
peer1=a58323fabfb873fc70a7402dd48ff23c9cca3e88186fc859ba4b90b033ea405f
peer2=ff5503b419d579238780ad5e2bfe2b9702e44ea17bbe821d0efb62a2ac446941
node_unit=siworld-pool-node.service
gateway_unit=siworld-pool-gateway.service
units="$node_unit $gateway_unit"
binaries="siworld-eng2-node siworld-pool-hash siworld-address"
programs="pool.py fees.py settle.py mine.py admin.py"
private="genesis.bin resident.json recipient.bin peer-1.json peer-2.json"
deploy_scripts="stop-node.sh"
deploy_assets="$units"

# Carry separately staged publication assets as files for the later edge installer.
for file in install-edge.sh publish-edge.sh start-miner.sh; do
    if [ -e "$bundle/deploy/$file" ] || [ -L "$bundle/deploy/$file" ]; then
        deploy_scripts="$deploy_scripts $file"
    fi
done
for file in index.html nginx.conf pool-hero.webp site.caddy admin.html siworld-pool-admin.service; do
    if [ -e "$bundle/deploy/$file" ] || [ -L "$bundle/deploy/$file" ]; then
        deploy_assets="$deploy_assets $file"
    fi
done

python3 - "$bundle" "$build" "$peer1" "$peer2" "$programs $private" "$deploy_scripts $deploy_assets" "$binaries" <<'PY'
import json
import re
import stat
import sys
from pathlib import Path

bundle, build = map(Path, sys.argv[1:3])
peers = sys.argv[3:5]
files, deployment, binaries = (value.split() for value in sys.argv[5:])
paths = [bundle / name for name in files]
paths += [bundle / "deploy" / name for name in deployment]
paths += [build / name for name in [*binaries, "SHA256SUMS"]]
seen = set()
for path in paths:
    info = path.lstat()
    inode = (info.st_dev, info.st_ino)
    if not stat.S_ISREG(info.st_mode) or inode in seen:
        raise SystemExit(f"Non-regular or duplicate input file {path.name}")
    seen.add(inode)
lines = (build / "SHA256SUMS").read_bytes().splitlines()
entries = [re.fullmatch(rb"[0-9a-f]{64} [ *]([a-z0-9-]+)", line) for line in lines]
if any(entry is None for entry in entries) or sorted(
    entry[1].decode("ascii") for entry in entries
) != sorted(binaries):
    raise SystemExit("Build checksum manifest must list exactly the three pinned filenames.")
resident = json.loads((bundle / "resident.json").read_bytes())
if (resident.get("version"), resident.get("role")) != (2, "miner") or any(
    key not in resident or resident[key] is not value
    for key, value in {"engineering": True, "listen": None, "mining": True, "checkpoint_key": None}.items()
):
    raise SystemExit("Resident must be an outbound-only miner without a checkpoint key.")
if len(resident["peers"]) != len(peers):
    raise SystemExit("Resident must use exactly the two pinned peers.")
for index, (peer, fingerprint) in enumerate(zip(resident["peers"], peers), 1):
    descriptor = json.loads((bundle / f"peer-{index}.json").read_bytes())
    if (
        peer["fingerprint"] != fingerprint
        or descriptor["fingerprint"] != fingerprint
        or peer["descriptor"] != descriptor["descriptor"]
        or peer["dial"] is not True
    ):
        raise SystemExit(f"Resident peer {index} differs from its expected pin.")
if (bundle / "recipient.bin").stat().st_size != 1232:
    raise SystemExit("Invalid native payment address size.")
PY
(cd "$build" && sha256sum --check --strict SHA256SUMS)
(cd "$bundle" && printf '%s  genesis.bin\n' "$genesis_sha" | sha256sum --check --strict)

exec 9>/run/siworld-pool-private-install.lock
flock -x 9

present() {
    [ -e "$1" ] || [ -L "$1" ]
}

require_same() {
    if [ ! -f "$2" ] || [ -L "$2" ] || ! cmp -s -- "$1" "$2"; then
        fail "Existing file differs: $2"
    fi
}

ensure_dir() {
    if present "$1"; then
        [ -d "$1" ] && [ ! -L "$1" ] &&
            [ "$(stat -c '%U:%G:%a' -- "$1")" = "$2:$2:$3" ] ||
            fail "Unexpected directory ownership or mode: $1"
    else
        install -d -m "$3" -o "$2" -g "$2" -- "$1"
    fi
}

staging=''
temporary=''
trap '[ -z "$temporary" ] || rm -f -- "$temporary"; [ -z "$staging" ] || rm -rf -- "$staging"' EXIT
trap 'exit 1' HUP INT TERM

publish_file() {
    if present "$2"; then
        require_same "$1" "$2"
        [ "$(stat -c '%U:%G:%a' -- "$2")" = "$3:$3:$4" ] ||
            fail "Unexpected file ownership or mode: $2"
        return
    fi
    temporary=$(mktemp -- "$(dirname -- "$2")/.siworld-install.XXXXXX")
    install -m "$4" -o "$3" -g "$3" -- "$1" "$temporary"
    mv -T -- "$temporary" "$2"
    temporary=''
}

active=false
for unit in $units; do
    path=/etc/systemd/system/$unit
    fragment=$(systemctl show --property=FragmentPath --value "$unit")
    [ -z "$fragment" ] || [ "$fragment" = "$path" ] ||
        fail "Unit resolves outside its expected path: $unit"
    [ -z "$(systemctl show --property=DropInPaths --value "$unit")" ] ||
        fail "Unexpected systemd drop-in: $unit"
    if present "$path"; then
        require_same "$bundle/deploy/$unit" "$path"
    fi
    case "$(systemctl show --property=ActiveState --value "$unit")" in
        active|activating|deactivating|reloading) active=true ;;
        inactive|failed) ;;
        *) fail "Cannot determine state for $unit." ;;
    esac
done

ensure_dir "$base" root 755
ensure_dir "$base/releases" root 755
if present "$base/current"; then
    [ -L "$base/current" ] && [ "$(readlink -- "$base/current")" = "$release" ] ||
        fail "Current points to a different release."
elif "$active"; then
    fail "An active service has no matching current release."
fi

if ! getent passwd "$user" >/dev/null; then
    if getent group "$user" >/dev/null; then
        useradd --system --gid "$user" --home-dir "$state" --shell /usr/sbin/nologin --no-create-home "$user"
    else
        useradd --system --user-group --home-dir "$state" --shell /usr/sbin/nologin --no-create-home "$user"
    fi
fi
[ "$(id -u "$user")" != 0 ] && [ "$(id -gn "$user")" = "$user" ] ||
    fail "Unexpected service account."
case "$(getent passwd "$user" | cut -d: -f7)" in
    /usr/sbin/nologin|/sbin/nologin) ;;
    *) fail "The service account must use nologin." ;;
esac

staging=$(mktemp -d -- "$base/releases/.$id.XXXXXX")
install -d -m 755 -- "$staging/bin" "$staging/deploy"
for file in $binaries; do install -m 755 -- "$build/$file" "$staging/bin/$file"; done
install -m 644 -- "$build/SHA256SUMS" "$staging/bin/SHA256SUMS"
for file in $programs; do install -m 644 -- "$bundle/$file" "$staging/$file"; done
for file in $deploy_assets; do install -m 644 -- "$bundle/deploy/$file" "$staging/deploy/$file"; done
for file in $deploy_scripts; do install -m 755 -- "$bundle/deploy/$file" "$staging/deploy/$file"; done
(cd "$staging/bin" && sha256sum --check --strict --status SHA256SUMS)
chmod 755 -- "$staging"
if present "$release"; then
    if [ ! -d "$release" ] || [ -L "$release" ] || ! diff -qr -- "$staging" "$release"; then
        fail "Existing release differs from this bundle."
    fi
else
    mv -T -- "$staging" "$release"
    staging=''
fi

for directory in "$state" "$node" "$ipc"; do ensure_dir "$directory" "$user" 700; done
if "$active"; then
    require_same "$bundle/genesis.bin" "$node/genesis.bin"
    require_same "$bundle/resident.json" "$state/resident.json"
    require_same "$bundle/recipient.bin" "$state/recipient.bin"
else
    publish_file "$bundle/genesis.bin" "$node/genesis.bin" "$user" 600
    publish_file "$bundle/resident.json" "$state/resident.json" "$user" 600
    publish_file "$bundle/recipient.bin" "$state/recipient.bin" "$user" 600
fi

native() {
    RAYON_NUM_THREADS=4 SIWORLD_COMPOSITION_HIDING_WORKERS=2 \
        runuser -u "$user" -- "$release/bin/siworld-eng2-node" "$@"
}

[ "$(native genesis-id "$node")" = "$genesis" ] || fail "Native genesis identifier does not match."
if ! "$active"; then
    if present "$node/native-peer-identity.secret"; then
        native identity-public "$node" --expected-genesis "$genesis" >/dev/null
    else
        for path in "$node"/chain*.redb; do
            ! present "$path" || fail "Existing chain data has no peer identity."
        done
        native identity-init "$node" --expected-genesis "$genesis" >/dev/null
    fi
fi

index=0
for fingerprint in "$peer1" "$peer2"; do
    index=$((index + 1))
    descriptor="$bundle/peer-$index.json"
    pin="$node/peer-$fingerprint.pin"
    if ! present "$pin" && ! "$active"; then
        # The input bundle can be unreadable to the service account.
        temporary=$(mktemp /run/siworld-pool-peer.XXXXXX)
        install -m 644 -- "$descriptor" "$temporary"
        native peer-pin "$node" "$temporary" "$fingerprint" --expected-genesis "$genesis"
        rm -f -- "$temporary"
        temporary=''
    fi
    [ -f "$pin" ] && [ ! -L "$pin" ] || fail "Missing valid on-disk peer pin."
    python3 - "$descriptor" "$pin" "$fingerprint" <<'PY'
import json
import sys
from pathlib import Path

source, pin = map(Path, sys.argv[1:3])
descriptor = bytes.fromhex(json.loads(source.read_bytes())["descriptor"])
binding = descriptor[4:102]
expected = b"SWIP" + binding + bytes.fromhex(sys.argv[3])
if pin.stat().st_size != len(expected) or pin.read_bytes() != expected:
    raise SystemExit("Existing peer pin differs from its deployment binding.")
PY
done

preferences=$node/mining-preferences.json
if ! present "$preferences" && ! "$active"; then
    native configure-miner "$node" voyager "$state/recipient.bin" --expected-genesis "$genesis"
fi
[ -f "$preferences" ] && [ ! -L "$preferences" ] || fail "Missing native mining preferences."
python3 - "$preferences" "$state/recipient.bin" <<'PY'
import json
import sys
from pathlib import Path

preferences, recipient = map(Path, sys.argv[1:])
address = recipient.read_bytes()
expected = {
    "version": 1,
    "network": "d38a665e4751c7cb6153ad56df86426303121524edca5158b8d60b4fc53b638f",
    "reward_mode": "voyager",
    "owner": address[:48].hex(),
    "encapsulation_key": address[48:].hex(),
}
if json.loads(preferences.read_bytes()) != expected:
    raise SystemExit("Existing mining preferences differ from the deployment recipient.")
PY

if ! "$active"; then
    has_store=false
    for path in "$node"/chain*.redb; do
        if present "$path"; then has_store=true; fi
    done
    if ! "$has_store"; then
        native init-store "$node" --expected-genesis "$genesis"
    fi
    native restart-check "$node" --expected-genesis "$genesis"
fi
if ! present "$base/current"; then
    [ -z "$staging" ] || rm -rf -- "$staging"
    staging=$(mktemp -d -- "$base/.current.XXXXXX")
    ln -s -- "$release" "$staging/current"
    mv -T -- "$staging/current" "$base/current"
fi
for unit in $units; do
    publish_file "$release/deploy/$unit" "/etc/systemd/system/$unit" root 644
done
systemctl daemon-reload
for unit in $units; do
    [ "$(systemctl show --property=FragmentPath --value "$unit")" = "/etc/systemd/system/$unit" ] &&
        [ -z "$(systemctl show --property=DropInPaths --value "$unit")" ] ||
        fail "Systemd did not load the expected unit: $unit"
done
systemctl enable --now "$node_unit" "$gateway_unit"
for unit in $units; do
    systemctl is-active --quiet "$unit"
    systemctl is-enabled --quiet "$unit"
done
printf 'Private release %s active.\n' "$id"
