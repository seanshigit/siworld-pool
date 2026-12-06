"""CPU miner for the SIWORLD pool HTTP protocol."""
import argparse
from contextlib import contextmanager
import json
from ssl import SSLCertVerificationError
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from pool import hex_string


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def post(opener, url, endpoint, data):
    request = Request(f"{url}/v1/{endpoint}", data=json.dumps(data).encode(),
                      headers={"Content-Type": "application/json"})
    delay = 2
    while True:
        try:
            with opener.open(request, timeout=20) as response:
                result = json.loads(response.read(4096))
            if not isinstance(result, dict) or "status_code" in result:
                raise ValueError("invalid_pool_response")
            return result
        except HTTPError as error:
            with error:
                if error.code not in (429, 502, 503, 504):
                    try:
                        reason = json.loads(error.read(4096)).get("error", "invalid_pool_response")
                    except (ValueError, AttributeError):
                        reason = "invalid_pool_response"
                    return {"status_code": error.code, "error": reason}
        except URLError as error:
            if isinstance(error.reason, SSLCertVerificationError):
                raise ValueError("pool TLS certificate verification failed") from error
        except (TimeoutError, ConnectionError):
            pass
        time.sleep(delay)
        delay = min(delay * 2, 30)


FAST_BATCH = 256


@contextmanager
def fast_worker(executable, threads):
    if threads is None:
        yield None
        return
    with subprocess.Popen(
        [executable, "worker", str(threads)], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, text=True, encoding="ascii",
    ) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()


def fast_reply(process):
    for line in process.stdout:
        if line == "done\n":
            return
        if line == "error\n":
            raise ValueError("RandomX fast search failed")
        nonce, _ = line.split()
        yield nonce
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
            for _ in reply:
                pass


def light_nonces(process):
    for line in process.stdout:
        nonce, _ = line.split()
        yield nonce
    if process.wait() != 0:
        raise ValueError("RandomX search failed")


@contextmanager
def search(executable, job, worker):
    if worker is not None:
        nonces = fast_nonces(worker, job)
        try:
            yield nonces
        finally:
            nonces.close()
        return
    with subprocess.Popen(
        [executable, "search", job["epoch_key"], job["id"], job["nonce_start"],
         str(job["nonce_count"]), job["share_target"]],
        stdout=subprocess.PIPE, text=True, encoding="ascii",
    ) as process:
        try:
            yield light_nonces(process)
        finally:
            if process.poll() is None:
                process.terminate()


def mine(args):
    with fast_worker(args.hash_cli, args.fast_threads) as worker:
        mine_jobs(args, worker)


def mine_jobs(args, worker):
    direct = urlsplit(args.url).hostname == "127.0.0.1"
    opener = build_opener(ProxyHandler({} if direct else None), NoRedirect())
    while True:
        job = post(opener, args.url, "job", {"address": args.address})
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
        with search(args.hash_cli, job, worker) as nonces:
            for nonce in nonces:
                result = post(opener, args.url, "share", {"lease": job["lease"], "nonce": nonce})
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
    parser.add_argument("--url", required=True)
    parser.add_argument("--address", required=True)
    parser.add_argument("--network", required=True)
    parser.add_argument("--genesis", required=True)
    parser.add_argument("--hash-cli", required=True)
    parser.add_argument("--fast-threads", metavar="N", type=int,
                        help="reuse a full RandomX dataset and search with N CPU threads")
    parser.add_argument("--once", action="store_true", help="exit after the first accepted share")
    args = parser.parse_args()
    if args.fast_threads is not None and not 1 <= args.fast_threads <= 256:
        parser.error("--fast-threads must be between 1 and 256")
    args.url = args.url.rstrip("/")
    url = urlsplit(args.url)
    if (not url.hostname or url.username is not None or url.query or url.fragment or url.path
        or (url.scheme != "https" and not (url.scheme == "http" and url.hostname == "127.0.0.1"))):
        parser.error("use HTTPS, or HTTP on 127.0.0.1 for local testing")
    if not all(hex_string(value, 64) and int(value, 16) for value in (args.network, args.genesis)):
        parser.error("network and genesis must each be 32 bytes of lowercase hex")
    try:
        mine(args)
    except KeyboardInterrupt:
        pass
    except ValueError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
