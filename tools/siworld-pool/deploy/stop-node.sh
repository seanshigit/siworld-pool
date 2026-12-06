#!/bin/sh
set -eu

state=/var/lib/siworld-pool/node
node=/opt/siworld-pool/current/bin/siworld-eng2-node
pid=${1:?systemd did not pass a process ID}
if ! kill -0 "$pid" 2>/dev/null; then
    exit 0
fi
run_id=$(/usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["run_id"])' < "$state/service-status.json")
"$node" stop "$state" "$run_id"
while kill -0 "$pid" 2>/dev/null; do
    sleep 1
done
