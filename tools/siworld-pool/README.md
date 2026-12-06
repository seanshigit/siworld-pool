# SIWORLD public testnet pool

This branch adapts the RandomX implementation in [upstream draft PR #23](https://github.com/howard1984/siworld/pull/23) at commit `dd70ea4c3537b12a389583a38e106657150d7d8a`. The gateway listens on loopback. Public miners reach it over HTTPS using the bundled `mine.py` client.

The [public testnet download](https://siworld.io/sivault.html#linux-x86-64-v3) records build base `6904fa2209e2d0a9f248c16976557c7df6c58db0` plus a source overlay. The official [sealed public testnet genesis](https://wallet-api-1.siworld.io/api/v2/wallet/genesis) matches the download manifest SHA-256 `72e23f7f1e2dbd43174d3abb8e3db93a76188adab5d68ef797e9aa84486b228d`. It encodes economics revision 4. The node and wallet parser reproduce its genesis and rules IDs. Revision 4 binds a 12% development-fund allocation and immutable issuance fee amount and destination.

Independent verification of the official wallet export accepted the linked RandomX and ASERT header history through height 175 and authenticated the height-144 checkpoint authorized at height 168. An authenticated ordinary peer session also delivered the full public height-1 block, `ca8221f83927da3c18539bb2c0f15781d90056f862242f9e33718ae5af50950d`. The node verified its transaction and settlement proofs and applied it to a disposable store. The revision-4 local proof fixture separately produced an actual RandomX block using a distinct easy-work genesis. A second native store validated that local block and reopened it. The [SIWORLD synchronization specification](https://siworld.io/whitepaper.html) requires a joining node to validate the full proof-bearing blocks after a checkpoint before it can mine on that chain state.

For the published revision-4 genesis, outbound miner sessions use the authenticated `SWM1` route and verify official mesh policy revision 1. That policy is bound to the admitted chain's original governance roster and to the exact signed statement. A policy change or roster rotation requires an updated compatible build before the resident can become ready. The existing signed checkpoint import remains a separate entry point.

A live outbound resident validated the full chain from genesis to height 184 and reached readiness with checkpoint 156 observed. A local RandomX pool worker then found public testnet block 186, `8e7223dbf6c95d78211b13db4b8854e3980dffc4c3b946028ac16555d0163306`. All three official wallet services returned the same canonical header. A subsequent check found it in the chain ending at height 187. See the [first public block evidence](testnet-block-186.json).

## Install a desktop miner

Choose your operating system and processor on the [pool site](https://siworld-pool.192-238-240-212.sslip.io/). The release provides Windows x86-64, macOS for Apple silicon and Intel, and Linux for x86-64 and ARM64. Install Python 3.11 or newer. The pool site and instructions are usable on phones and tablets. The packaged miner runs on a desktop or server.

Compare the downloaded archive with `SHA256SUMS` from [GitHub Releases](https://github.com/seanshigit/siworld-pool/releases), then unpack it. Open a terminal in the unpacked folder and replace `YOUR_FULL_SIVF1_ADDRESS` with your complete public testnet receiving address.

On macOS and Linux:

```sh
./start.sh 'YOUR_FULL_SIVF1_ADDRESS' --status --once
```

On Windows, open PowerShell:

```powershell
.\start.cmd "YOUR_FULL_SIVF1_ADDRESS" --status --once
```

The `--status` flag prints connection and mining progress. The miner stops after its first accepted share with `--once`. A JSON result with `"status": "share"` and a sequence number confirms that the pool recorded the share. Run again without `--once` to continue mining. Press Ctrl+C to stop.

## Build and verify

On a supported Unix host with the repository's pinned Rust toolchain, CMake, a C/C++ compiler, and Python 3.11 or newer, run from the repository root:

```sh
cargo test --locked --manifest-path crates/randomx-pow/Cargo.toml
cargo build --release --locked --manifest-path crates/randomx-pow/Cargo.toml --bin siworld-pool-hash
cargo build --locked --manifest-path crates/native-wallet-core/Cargo.toml --bin siworld-address
cargo check --locked --manifest-path crates/native-node/Cargo.toml --features eng2-runtime --bin siworld-eng2-node

SIWORLD_TEST_HASH_CLI="$PWD/crates/randomx-pow/target/release/siworld-pool-hash" \
SIWORLD_TEST_ADDRESS_CLI="$PWD/crates/native-wallet-core/target/debug/siworld-address" \
python3 -m unittest discover -s tools/siworld-pool -v
```

Decode the official genesis independently of any installed node state:

```sh
curl --fail --silent --show-error --location \
  https://wallet-api-1.siworld.io/api/v2/wallet/genesis -o "$fixture_genesis"
SIWORLD_PUBLIC_GENESIS_PATH="$fixture_genesis" \
cargo test --locked --manifest-path crates/native-node/Cargo.toml --features eng2-runtime \
  --lib public_testnet_genesis_binds_exact_rules_and_round_trips -- --ignored --nocapture
```

Use a new local path for `fixture_genesis`. The test pins the release SHA-256, rules commitment and genesis ID, checks the wallet decoder, and compares first-block reward and fund accounting to the published values.

The smoke test runs two real RandomX processes using synthetic receiving addresses. It tests ordinary shares and candidate delivery to the mailbox with a locally supplied job. It uses a temporary ledger and connects only to a loopback port.

The owner-local native acceptance test uses real block proofs and validates the
worker nonce on a separate store. The verified genesis file supplies revision 4 parameters for a distinct, easy-work local genesis. The fixture directory must have a canonical absolute path because the native identity store rejects symlink components.

```sh
fixture=$(mktemp -d)
fixture=$(cd "$fixture" && pwd -P)
touch "$fixture/disposable-fixture"
RAYON_NUM_THREADS=4 SIWORLD_COMPOSITION_HIDING_WORKERS=2 \
SIWORLD_RANDOMX_FIXTURE_DIR="$fixture" SIWORLD_PUBLIC_GENESIS_PATH="$fixture_genesis" \
cargo test --release --locked --manifest-path crates/native-node/Cargo.toml --features eng2-runtime \
  --lib randomx_pool_worker_nonce_is_admitted_by_independent_store_and_reopens -- --ignored --nocapture
```

## Connect an engineering node

Build `siworld-eng2-node` with the same manifest and feature flags, using `cargo build --release`. Start an initialized Voyager miner using the [engineering node procedures](../../docs/eng2-resident-runtime.md). Use an isolated genesis and a disposable dedicated node data directory. Set `SIWORLD_POOL_IPC_DIR` to an existing canonical absolute directory with mode `0700`, owned by the same OS user as the node and gateway. Resolve any symlink components with `cd` and `pwd -P` before starting either process. The node retains the full candidate, verifies a supplied winning nonce, and uses its existing admission path. The gateway only sees a public job descriptor and sends back a nonce.

Run the gateway with the exact network and genesis IDs used by the engineering node:

```sh
python3 tools/siworld-pool/pool.py --directory "$pool_ipc" \
  --network "$pool_network" --genesis "$pool_genesis" --share-target "$pool_share_target" \
  serve --port 3833 \
  --hash-cli "$PWD/crates/randomx-pow/target/release/siworld-pool-hash" \
  --address-cli "$PWD/crates/native-wallet-core/target/debug/siworld-address"
```

Supply a nonzero 64-character lowercase hexadecimal share target. Larger targets accept more submissions. Use a low share rate outside controlled smoke tests. The local client takes a full `sivf1` receiving address for that network:

```sh
python3 tools/siworld-pool/mine.py --url http://127.0.0.1:3833 \
  --address "$pool_miner_address" --network "$pool_network" --genesis "$pool_genesis" \
  --hash-cli "$PWD/crates/randomx-pow/target/release/siworld-pool-hash"
```

For higher CPU throughput, add `--fast-threads N` on a host with room for the persistent RandomX dataset and native proving. Each search thread uses its own VM and shares one dataset with the other threads.

`POST /v1/job` takes an address and returns a job descriptor, its share target, and a lease for a disjoint nonce range. `POST /v1/share` takes the lease and a numeric nonce encoded as 16 lowercase hexadecimal characters. The gateway independently rehashes the proof, records qualifying shares once, and writes the first qualifying network candidate to the private mailbox. A `candidate` response means the submission met the network target. The node determines whether the block can be accepted.

## Operator console

Open `/admin/` over HTTPS using the operator login. The console shows masked payout addresses, the latest job and accepted share times, and accepted share counts. A miner is considered active when a job or accepted share was recorded within the last ten minutes. Legacy miners may retain accepted share counts without a recorded activity time.

The pool fee starts at 0%. Each change is recorded in integer basis points and applies to shares accepted after the saved sequence boundary. The public `GET /v1/fee` path reports the current rate. Set the rate in the console. Changes do not alter earlier shares or existing frozen allocations.

On a self-hosted installation, stage the operator files in `/opt/siworld-pool/ops-current` and provision a separate randomly generated operator password. Store its lowercase SHA-256 digest in `/etc/siworld-pool-admin/admin-password.sha256` with owner `siworldpool` and mode `0400`. Keep its directory owned by root with group `siworldpool` and mode `0710`. Enable the supplied admin unit after starting the gateway and verify its loopback health before applying the pool's Caddy site configuration.

## Settlement preview

`pool.py ... preview --job JOB --nonce NONCE --after-sequence SEQ --atoms ATOMS` previews how many SIP atoms each address would receive from a supplied reward. The range starts after the supplied ledger sequence and ends at the winning share. Each qualifying share carries an integer weight derived from its target. Amounts round down, then leftover atoms go to the largest remainders with lexical address ordering to break ties. The gateway stores no spending keys.

Use an independently verified canonical block and a wallet-verified reward before using the preview for settlement. Voyager's first reward becomes spendable after 24 blocks. An effective checkpoint must also cover the block before final settlement. The preview reads the ledger and prints the calculated allocations.

An operator can freeze an allocation draft with `settle.py --directory DIRECTORY --attestation OWNER_JSON` after independently checking the canonical block, the receiving wallet's actual reward, its unlock height, and the covering checkpoint. The owner-only evidence format is exercised in `test_settle.py`. Identical submissions return the original draft. The command records allocations in the share ledger and leaves payment signing and submission to the wallet operator.

On the deployed service, use `/opt/siworld-pool/ops-current/settle.py` to include the fee schedule. New drafts separately record the verified gross reward, the pool fee, and the per-miner allocations in atoms.

## Public testnet acceptance

Download the Linux x86-64 miner from [GitHub Releases](https://github.com/seanshigit/siworld-pool/releases) and use the connection instructions on the [pool site](https://siworld-pool.192-238-240-212.sslip.io/). GitHub Releases publishes SHA-256 checksums and the corresponding source.

On December 7, 2026, the live server synchronized with the public testnet and issued a job at height 199. An external miner solved a real RandomX share over HTTPS. The server accepted it and persisted it as sequence 1 in the production share ledger. The published Linux archive was downloaded, checked against `SHA256SUMS`, and submitted sequence 2 using `start.sh` with eight threads. This ledger starts with the KVM launch. The [height-186 commissioning block](testnet-block-186.json) was mined during validation before launch.

Operators verify the canonical block, actual wallet receipt, maturity, and signed checkpoint coverage before freezing an allocation. The pool does not initiate payments automatically.

The deployment scripts require `SIWORLD_POOL_EXPECTED_HOST` to match the target machine's hostname. Provide the runtime bundle and build staging separately from the repository. Directories passed to the installers must use canonical absolute paths.
