#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
    printf '%s\n' 'Usage: ./start.sh SIVF1_ADDRESS [--fast-threads N]' >&2
    exit 2
fi
address=$1
shift
cd "$(dirname -- "$0")"
exec python3 -B ./mine.py \
    --url https://siworld-pool.192-238-240-212.sslip.io \
    --address "$address" \
    --network d38a665e4751c7cb6153ad56df86426303121524edca5158b8d60b4fc53b638f \
    --genesis 38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068 \
    --hash-cli ./siworld-pool-hash "$@"
