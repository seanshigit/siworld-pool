"""Loopback pool gateway for a node on the same host."""
import argparse
import fcntl
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import sqlite3
import stat
import subprocess
import tempfile
import time

from fees import BASIS_POINTS, ensure_fee_schema, rated_shares


NONCE_COUNT = 4096
MESSAGE_LIMIT = 4096
JOB_MAX_AGE = 45
HEX = re.compile(r"[0-9a-f]+")
ADDRESS = re.compile(r"sivf1[a-z2-7]{2037}")


class Rejected(ValueError):
    def __init__(self, reason, status=400):
        super().__init__(reason)
        self.status = status


def hex_string(value, width):
    return isinstance(value, str) and len(value) == width and HEX.fullmatch(value)


def small_json(path, max_age=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("bridge message must be an owner-only regular file")
        if max_age is not None and not -5 <= time.time() - info.st_mtime <= max_age:
            raise ValueError("job heartbeat expired")
        data = source.read(MESSAGE_LIMIT + 1)
    if len(data) > MESSAGE_LIMIT:
        raise ValueError("message too large")
    return json.loads(data)


def write_json(path, obj):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pool-", delete=False) as stream:
        pending = Path(stream.name)
        try:
            stream.write(json.dumps(obj, separators=(",", ":")).encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(pending, path)
        finally:
            pending.unlink(missing_ok=True)


class Pool:
    def __init__(self, directory, network, genesis, share_target, verify, check_address):
        info = directory.stat()
        if not directory.is_absolute() or directory.is_symlink() or not stat.S_ISDIR(info.st_mode):
            raise ValueError("bridge directory must be absolute")
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("bridge directory must be owner controlled and mode 0700")
        if not all(hex_string(value, 64) and int(value, 16) for value in (network, genesis, share_target)):
            raise ValueError("invalid chain pin or share target")
        self.directory = directory
        self.network = network
        self.genesis = genesis
        self.share_target = share_target
        self.verify = verify
        self.check_address = check_address
        self.lease_job = None
        self.db = sqlite3.connect(directory / "pool.sqlite3")
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS chain (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                network TEXT NOT NULL, genesis TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS templates (
                id TEXT PRIMARY KEY, payload TEXT NOT NULL, next_range INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS workers (address TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS worker_activity (
                address TEXT PRIMARY KEY REFERENCES workers(address),
                last_job INTEGER,
                last_share INTEGER
            );
            CREATE TABLE IF NOT EXISTS leases (
                token TEXT PRIMARY KEY, job TEXT NOT NULL REFERENCES templates(id),
                address TEXT NOT NULL REFERENCES workers(address), range_id INTEGER NOT NULL,
                target TEXT NOT NULL, UNIQUE(job, range_id)
            );
            CREATE TABLE IF NOT EXISTS shares (
                seq INTEGER PRIMARY KEY, job TEXT NOT NULL REFERENCES templates(id),
                nonce TEXT NOT NULL, address TEXT NOT NULL REFERENCES workers(address),
                target TEXT NOT NULL, digest TEXT NOT NULL, candidate INTEGER NOT NULL,
                UNIQUE(job, nonce)
            );
            CREATE INDEX IF NOT EXISTS winner ON shares(job, seq) WHERE candidate = 1;
            CREATE INDEX IF NOT EXISTS shares_by_worker ON shares(address);
        """)
        with self.db:
            ensure_fee_schema(self.db)
            self.db.execute("INSERT OR IGNORE INTO chain VALUES (1, ?, ?)", (network, genesis))
        if self.db.execute("SELECT network, genesis FROM chain").fetchone() != (network, genesis):
            self.db.close()
            raise ValueError("ledger belongs to another chain")

    def job(self):
        try:
            job = small_json(self.directory / "job.json", JOB_MAX_AGE)
        except (OSError, UnicodeError, ValueError) as error:
            raise Rejected("job_unavailable", 503) from error
        if not isinstance(job, dict) or any(
            not hex_string(job.get(key), 64)
            for key in ("id", "parent", "epoch_key", "network_target", "network", "genesis")
        ):
            raise Rejected("invalid_job", 503)
        if type(job.get("height")) is not int or not 1 <= job["height"] < (1 << 64):
            raise Rejected("invalid_job", 503)
        if int(job["network_target"], 16) == 0:
            raise Rejected("invalid_job", 503)
        if (job["network"], job["genesis"]) != (self.network, self.genesis):
            raise Rejected("wrong_chain", 503)
        return job

    def issue(self, address):
        if not isinstance(address, str) or not ADDRESS.fullmatch(address):
            raise Rejected("invalid_address")
        job = self.job()
        if self.candidate(job["id"]):
            raise Rejected("candidate_pending", 503)
        if not self.db.execute("SELECT 1 FROM workers WHERE address = ?", (address,)).fetchone():
            if not self.check_address(address):
                raise Rejected("invalid_address")
        token = secrets.token_hex(16)
        target = max(self.share_target, job["network_target"])
        payload = json.dumps(job, sort_keys=True, separators=(",", ":"))
        with self.db:
            if self.lease_job != job["id"]:
                self.db.execute("DELETE FROM leases WHERE job <> ?", (job["id"],))
            self.db.execute("INSERT OR IGNORE INTO workers VALUES (?)", (address,))
            self.db.execute("INSERT OR IGNORE INTO templates (id, payload) VALUES (?, ?)", (job["id"], payload))
            saved, range_id = self.db.execute(
                "SELECT payload, next_range FROM templates WHERE id = ?", (job["id"],)
            ).fetchone()
            if saved != payload:
                raise Rejected("job_changed", 503)
            if range_id >= (1 << 64) // NONCE_COUNT:
                raise Rejected("nonce_exhausted", 503)
            self.db.execute("UPDATE templates SET next_range = next_range + 1 WHERE id = ?", (job["id"],))
            self.db.execute(
                "INSERT INTO leases VALUES (?, ?, ?, ?, ?)", (token, job["id"], address, range_id, target)
            )
            self.db.execute(
                "INSERT INTO worker_activity (address, last_job) VALUES (?, ?) "
                "ON CONFLICT(address) DO UPDATE SET last_job = excluded.last_job",
                (address, int(time.time())),
            )
        self.lease_job = job["id"]
        return {
            **job, "lease": token, "share_target": target,
            "nonce_start": f"{range_id * NONCE_COUNT:016x}", "nonce_count": NONCE_COUNT,
        }

    def submit(self, token, nonce):
        if not hex_string(token, 32) or not hex_string(nonce, 16):
            raise Rejected("invalid_share")
        lease = self.db.execute(
            "SELECT job, address, range_id, target FROM leases WHERE token = ?", (token,)
        ).fetchone()
        if lease is None:
            raise Rejected("stale_job", 409)
        job_id, address, range_id, target = lease
        job = self.job()
        if job_id != job["id"]:
            raise Rejected("stale_job", 409)
        if int(nonce, 16) // NONCE_COUNT != range_id:
            raise Rejected("outside_nonce_range")
        saved = self.db.execute("SELECT payload FROM templates WHERE id = ?", (job_id,)).fetchone()
        if json.loads(saved[0]) != job:
            raise Rejected("job_changed", 503)
        if self.db.execute("SELECT 1 FROM shares WHERE job = ? AND nonce = ?", (job_id, nonce)).fetchone():
            raise Rejected("duplicate_share", 409)
        if self.candidate(job_id):
            raise Rejected("candidate_pending", 409)
        digest = self.verify(job["epoch_key"], job_id, nonce)
        if not hex_string(digest, 64):
            raise Rejected("verifier_unavailable", 503)
        if job != self.job():
            raise Rejected("stale_job", 409)
        if digest >= target:
            raise Rejected("low_difficulty")
        candidate = digest < job["network_target"]
        with self.db:
            cursor = self.db.execute(
                "INSERT INTO shares (job, nonce, address, target, digest, candidate) VALUES (?, ?, ?, ?, ?, ?)",
                (job_id, nonce, address, target, digest, candidate),
            )
            self.db.execute(
                "INSERT INTO worker_activity (address, last_share) VALUES (?, ?) "
                "ON CONFLICT(address) DO UPDATE SET last_share = excluded.last_share",
                (address, int(time.time())),
            )
        if candidate:
            try:
                self.publish_candidate()
            except (OSError, Rejected):
                # The share is durable and the service loop retries the handoff.
                pass
        return {"status": "candidate" if candidate else "share", "sequence": cursor.lastrowid}

    def candidate(self, job_id):
        return self.db.execute(
            "SELECT seq, nonce FROM shares WHERE job = ? AND candidate = 1 ORDER BY seq LIMIT 1", (job_id,)
        ).fetchone()

    def publish_candidate(self):
        job = self.job()
        winner = self.candidate(job["id"])
        if winner:
            path = self.directory / "solution.json"
            payload = {"job_id": job["id"], "nonce": winner[1]}
            try:
                current = small_json(path)
            except (OSError, UnicodeError, ValueError):
                current = None
            if current != payload:
                write_json(path, payload)

    def preview(self, job_id, nonce, after, atoms):
        return self.preview_detail(job_id, nonce, after, atoms)["allocations_in_atoms"]

    def preview_detail(self, job_id, nonce, after, atoms):
        if type(after) is not int or type(atoms) is not int or after < 0 or not 0 < atoms < (1 << 64):
            raise Rejected("invalid_preview")
        candidate = self.candidate(job_id)
        if candidate is None or candidate[1] != nonce or candidate[0] <= after:
            raise Rejected("candidate_not_found", 404)

        net_weights = {}
        breakdown = {}
        total_weight = fee_weight = 0
        for address, target, bps, revision, effective_after in rated_shares(self.db, after, candidate[0]):
            weight = (1 << 256) // int(target, 16)
            total_weight += weight
            fee_weight += weight * bps
            net_weight = weight * (BASIS_POINTS - bps)
            if net_weight:
                net_weights[address] = net_weights.get(address, 0) + net_weight
            tier = breakdown.setdefault(revision, {
                "bps": bps, "revision": revision, "effective_after_sequence": effective_after,
                "share_count": 0, "share_weight": 0,
            })
            tier["share_count"] += 1
            tier["share_weight"] += weight

        gross_weight = total_weight * BASIS_POINTS
        fee_atoms = atoms * fee_weight // gross_weight
        available = atoms - fee_atoms
        net_total = gross_weight - fee_weight
        amounts = {}
        if net_total:
            amounts = {address: available * weight // net_total for address, weight in net_weights.items()}
            order = sorted(net_weights, key=lambda address: (-(available * net_weights[address] % net_total), address))
            for address in order[: available - sum(amounts.values())]:
                amounts[address] += 1
        return {
            "gross_reward_atoms": atoms, "fee_atoms": fee_atoms, "allocations_in_atoms": amounts,
            "fee_breakdown": [
                {**tier, "share_weight": str(tier["share_weight"])}
                for _, tier in sorted(breakdown.items())
            ],
        }


class HashProcess:
    def __init__(self, executable):
        self.executable = executable
        self.child = None

    def close(self):
        if self.child:
            self.child.kill()
            self.child.communicate()
            self.child = None

    def __call__(self, key, seed, nonce):
        try:
            if self.child is None or self.child.poll() is not None:
                self.close()
                self.child = subprocess.Popen(
                    [self.executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
                )
            self.child.stdin.write(f"{key} {seed} {nonce}\n".encode("ascii"))
            if select.select([self.child.stdout], [], [], 15)[0]:
                return self.child.stdout.readline(66).decode("ascii").strip()
        except (OSError, UnicodeError):
            pass
        self.close()
        raise Rejected("verifier_unavailable", 503)


class Gateway(HTTPServer):
    def service_actions(self):
        try:
            self.pool.publish_candidate()
        except Rejected:
            pass
        except OSError:
            self.handle_error(None, self.server_address)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_request(self, code="-", size="-"):
        pass

    def do_POST(self):
        try:
            if self.path not in ("/v1/job", "/v1/share"):
                raise Rejected("not_found", 404)
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= MESSAGE_LIMIT or self.headers.get("Transfer-Encoding"):
                raise Rejected("invalid_length")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise Rejected("invalid_message")
            if self.path == "/v1/job":
                result = self.server.pool.issue(data.get("address"))
            else:
                result = self.server.pool.submit(data.get("lease"), data.get("nonce"))
            self.reply(200, result)
        except Rejected as error:
            self.reply(error.status, {"error": str(error)})
        except (UnicodeError, ValueError):
            self.reply(400, {"error": "invalid_message"})
        except (OSError, sqlite3.Error):
            self.reply(503, {"error": "storage_unavailable"})

    def reply(self, status, data):
        value = json.dumps(data, separators=(",", ":")).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(value)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(value)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--network", required=True)
    parser.add_argument("--genesis", required=True)
    parser.add_argument("--share-target", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--port", type=int, default=3833)
    serve.add_argument("--hash-cli", required=True)
    serve.add_argument("--address-cli", required=True)
    preview = commands.add_parser("preview")
    preview.add_argument("--job", required=True)
    preview.add_argument("--nonce", required=True)
    preview.add_argument("--after-sequence", type=int, default=0)
    preview.add_argument("--atoms", type=int, required=True)
    args = parser.parse_args()

    def address_check(address):
        try:
            answer = subprocess.run(
                [args.address_cli], input=json.dumps(
                    {"action": "inspect", "network": args.network, "address": address}
                ).encode(), capture_output=True, timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Rejected("address_verifier_unavailable", 503) from error
        if answer.returncode != 0:
            return False
        try:
            return json.loads(answer.stdout).get("full_address") == address
        except (ValueError, AttributeError) as error:
            raise Rejected("address_verifier_unavailable", 503) from error

    os.umask(0o077)
    verifier = HashProcess(args.hash_cli) if args.command == "serve" else None
    pool = Pool(args.directory, args.network, args.genesis, args.share_target, verifier, address_check)
    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    try:
        if args.command == "preview":
            result = pool.preview(args.job, args.nonce, args.after_sequence, args.atoms)
            print(json.dumps({"mode": "preview", "allocations_in_atoms": result}, indent=2))
            return
        # shortcut: single loopback gateway, add an authenticated reverse proxy and load tests before public use.
        with (args.directory / "gateway.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with Gateway(("127.0.0.1", args.port), Handler) as http:
                http.pool = pool
                print(f"Pool gateway listening at http://127.0.0.1:{http.server_port}", flush=True)
                http.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        pool.db.close()
        if verifier:
            verifier.close()


if __name__ == "__main__":
    main()
