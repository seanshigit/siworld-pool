"""Mine SIWORLD shares in the foreground using a public SIP receiving address."""
import argparse
from contextlib import contextmanager
from http.client import IncompleteRead
import json
import re
import shutil
from ssl import SSLCertVerificationError
import subprocess
import sys
from threading import Event, Timer
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

RESPONSE_BYTES = 4096
SHARE_RETRIES = 3
FAST_BATCH = 256
WORKER_RESPONSE_TIMEOUT = 180
WORKER_EXIT_TIMEOUT = 3


def hex_string(value, width):
    return isinstance(value, str) and len(value) == width and re.fullmatch(r"[0-9a-f]+", value)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def post(opener, url, endpoint, data, report=None):
    request = Request(f"{url}/v1/{endpoint}", data=json.dumps(data).encode(),
                      headers={"Content-Type": "application/json"})
    delay = 2
    retries = 0
    while True:
        try:
            with opener.open(request, timeout=20) as response:
                payload = response.read(RESPONSE_BYTES + 1)
                if len(payload) > RESPONSE_BYTES:
                    raise ValueError("invalid_pool_response")
                if getattr(response, "length", None):
                    raise IncompleteRead(b"")
                try:
                    result = json.loads(payload)
                except ValueError as error:
                    raise ValueError("invalid_pool_response") from error
            if not isinstance(result, dict) or "status_code" in result:
                raise ValueError("invalid_pool_response")
            return result
        except HTTPError as error:
            with error:
                if error.code not in (429, 502, 503, 504):
                    try:
                        reason = json.loads(error.read(RESPONSE_BYTES)).get("error", "invalid_pool_response")
                    except (ValueError, AttributeError, IncompleteRead, OSError):
                        reason = "invalid_pool_response"
                    return {"status_code": error.code, "error": reason}
        except URLError as error:
            if isinstance(error.reason, SSLCertVerificationError):
                raise ValueError("pool TLS certificate verification failed") from error
        except (TimeoutError, ConnectionError, IncompleteRead):
            pass
        if endpoint == "share" and retries == SHARE_RETRIES:
            return None
        if report is not None:
            report(f"Pool connection interrupted or busy. Retrying in {delay}s.")
        time.sleep(delay)
        delay = min(delay * 2, 30)
        retries += 1


def stop_worker(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=WORKER_EXIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextmanager
def hash_process(command, *, stdin=None):
    with subprocess.Popen(
        command, stdin=stdin,
        stdout=subprocess.PIPE, text=True, encoding="ascii",
    ) as process:
        try:
            yield process
        finally:
            stop_worker(process)


@contextmanager
def fast_worker(executable, threads):
    if threads is None:
        yield None
    else:
        with hash_process([executable, "worker", str(threads)], stdin=subprocess.PIPE) as process:
            process.stdin.reconfigure(newline="\n")
            yield process


def worker_line(process, timeout):
    expired = Event()

    def stop_stalled_worker():
        expired.set()
        process.kill()

    timer = Timer(timeout, stop_stalled_worker)
    timer.daemon = True
    timer.start()
    try:
        line = process.stdout.readline(83)
    finally:
        timer.cancel()
        timer.join()
    if expired.is_set():
        raise ValueError("RandomX worker stopped responding. Restart the miner and check the worker binary.")
    return line


def parse_worker_nonce(line):
    if not re.fullmatch(r"[0-9a-f]{16} [0-9a-f]{64}\n", line):
        raise ValueError("invalid RandomX worker output")
    return line[:16]


def fast_reply(process):
    while line := worker_line(process, WORKER_RESPONSE_TIMEOUT):
        if line == "done\n":
            return
        if line == "error\n":
            raise ValueError("RandomX fast search failed")
        yield parse_worker_nonce(line)
    raise ValueError("RandomX fast worker exited before finishing the batch")


def fast_nonces(process, job):
    start = int(job["nonce_start"], 16)
    for offset in range(0, job["nonce_count"], FAST_BATCH):
        count = min(FAST_BATCH, job["nonce_count"] - offset)
        try:
            process.stdin.write(
                f"{job['epoch_key']} {job['id']} {start + offset:016x} {count} {job['share_target']}\n"
            )
            process.stdin.flush()
        except OSError as error:
            raise ValueError("RandomX fast worker is unavailable") from error
        reply = fast_reply(process)
        try:
            for nonce in reply:
                yield nonce
        finally:
            # Drain only the active batch after a stale share, keeping the epoch dataset.
            if process.poll() is None:
                for _ in reply:
                    pass


def light_nonces(process, count=0):
    # A slow CPU may finish the whole range without emitting a single share.
    timeout = max(WORKER_RESPONSE_TIMEOUT, count / 8)
    while line := worker_line(process, timeout):
        yield parse_worker_nonce(line)
    try:
        status = process.wait(timeout=WORKER_EXIT_TIMEOUT)
    except subprocess.TimeoutExpired as error:
        raise ValueError("RandomX worker closed its output without exiting") from error
    if status != 0:
        raise ValueError("RandomX search failed")


@contextmanager
def search(executable, job, worker):
    if worker is not None:
        nonces = fast_nonces(worker, job)
        try:
            yield nonces
        except KeyboardInterrupt:
            stop_worker(worker)
            raise
        finally:
            nonces.close()
        return
    with hash_process([executable, "search", job["epoch_key"], job["id"], job["nonce_start"],
                       str(job["nonce_count"]), job["share_target"]]) as process:
        yield light_nonces(process, job["nonce_count"])


def mine(args):
    with fast_worker(args.hash_cli, args.fast_threads) as worker:
        mine_jobs(args, worker)


def mine_jobs(args, worker):
    direct = urlsplit(args.url).hostname == "127.0.0.1"
    opener = build_opener(ProxyHandler({} if direct else None), NoRedirect())

    def report(message):
        if getattr(args, "status", False):
            print(message, file=sys.stderr, flush=True)

    mode = "low-memory mode, one CPU thread" if worker is None else f"full dataset, {args.fast_threads} CPU thread(s)"
    report(f"Connecting to the pool in {mode}. Press Ctrl+C to stop.")
    previous_job = None
    while True:
        job = post(opener, args.url, "job", {"address": args.address}, report)
        if "error" in job:
            raise ValueError(job["error"])
        if (job.get("network"), job.get("genesis")) != (args.network, args.genesis):
            raise ValueError("pool offered a job for a different chain")
        if (not all(hex_string(job.get(key), 64) for key in ("id", "epoch_key", "share_target"))
            or not hex_string(job.get("nonce_start"), 16)
            or not hex_string(job.get("lease"), 32)
            or type(job.get("nonce_count")) is not int or not 1 <= job["nonce_count"] <= 65536
            or int(job["nonce_start"], 16) + job["nonce_count"] > (1 << 64)):
            raise ValueError("invalid pool job")
        if job["id"] != previous_job:
            height = job.get("height")
            report(f"Searching at height {height}." if type(height) is int else "Searching new work.")
            previous_job = job["id"]
        with search(args.hash_cli, job, worker) as nonces:
            for nonce in nonces:
                result = post(opener, args.url, "share", {"lease": job["lease"], "nonce": nonce}, report)
                if result is None:
                    report("Share acknowledgement unavailable. Requesting fresh work.")
                    break
                if result.get("status_code") == 409:
                    if result.get("error") == "duplicate_share":
                        continue
                    if result.get("error") in ("stale_job", "candidate_pending"):
                        break
                if "error" in result:
                    raise ValueError(result["error"])
                if result.get("status") not in ("share", "candidate"):
                    raise ValueError("invalid_pool_response")
                print(json.dumps(result), flush=True)
                if args.once:
                    return
                if result["status"] == "candidate":
                    break


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="HTTPS pool endpoint")
    parser.add_argument("--address", required=True, help="your public SIP address beginning with sivf1")
    parser.add_argument("--network", required=True, help="pool network ID")
    parser.add_argument("--genesis", required=True, help="pool genesis ID")
    parser.add_argument("--hash-cli", required=True, help="path to the RandomX worker for this operating system")
    parser.add_argument("--fast-threads", metavar="N", type=int,
                        help="search with a full RandomX dataset and N CPU threads (default: low-memory, one thread)")
    parser.add_argument("--status", action="store_true", help="show connection and work status on stderr")
    parser.add_argument("--once", action="store_true", help="exit after the first accepted share")
    args = parser.parse_args()
    if args.fast_threads is not None and not 1 <= args.fast_threads <= 256:
        parser.error("--fast-threads must be between 1 and 256")
    args.url = args.url.rstrip("/")
    try:
        url = urlsplit(args.url)
        port = url.port
    except ValueError:
        parser.error("use a valid HTTPS pool endpoint")
    if (not url.hostname or port == 0 or url.username is not None or url.query or url.fragment or url.path
        or (url.scheme != "https" and not (url.scheme == "http" and url.hostname == "127.0.0.1"))):
        parser.error("use HTTPS, or HTTP on 127.0.0.1 for local testing")
    if not all(hex_string(value, 64) and int(value, 16) for value in (args.network, args.genesis)):
        parser.error("network and genesis must each be 32 bytes of lowercase hex")
    if not re.fullmatch(r"sivf1[a-z2-7]{2037}", args.address):
        parser.error("use a full public SIP receiving address beginning with sivf1")
    args.hash_cli = shutil.which(args.hash_cli)
    if args.hash_cli is None:
        parser.error("RandomX worker unavailable. Check --hash-cli and execute permissions.")
    try:
        mine(args)
    except KeyboardInterrupt:
        pass
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    except OSError as error:
        parser.exit(1, f"Could not run the RandomX worker. Check --hash-cli and execute permissions. {error}\n")


if __name__ == "__main__":
    main()
