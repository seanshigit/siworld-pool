"""Verify a packaged miner against one deterministic, loopback-only lease."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from threading import Thread
import zipfile


NETWORK = "d38a665e4751c7cb6153ad56df86426303121524edca5158b8d60b4fc53b638f"
GENESIS = "38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068"
# The native codec encodes the synthetic bytes 01 followed by 1,231 zero bytes.
ADDRESS = "sivf1ahjyuzs6i5i4ps3bkowvnx4gijrqgeqvetw4uukyxdlawt6fhnry6ai" + "a" * 1969 + "v32aecbkt5qji"
JOB = {
    "network": NETWORK, "genesis": GENESIS, "id": "ac" * 32, "epoch_key": "53" * 32,
    "nonce_start": "0000000000000001", "nonce_count": 1, "share_target": "ff" * 32,
    "lease": "06" * 16,
}
DIGEST = "6092dfa0f8bad91e92ea32c0a2653848fc0f766ecf112bb737785dd7e34405e6"
SHARE = {"status": "share", "sequence": 1}


class Fixture(BaseHTTPRequestHandler):
    calls = []

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.calls.append(self.path)
        if self.path == "/v1/job" and data == {"address": ADDRESS}:
            status, result = 200, JOB
        elif self.path == "/v1/share" and data == {
            "lease": JOB["lease"], "nonce": JOB["nonce_start"],
        }:
            status, result = 200, SHARE
        else:
            status, result = 400, {"error": "unexpected_fixture_request"}
        body = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def unpack(archive, directory, launcher, binary):
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    if archive.with_name(archive.name + ".sha256").read_text() != f"{checksum}  {archive.name}\n":
        raise ValueError("Archive checksum differs.")
    expected = {"SHA256SUMS", "LICENSE", "LICENSE-RandomX.txt", "NOTICE",
                "launch.py", "mine.py", "pool.py", "fees.py", launcher, binary}
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as packaged:
            if sorted(packaged.namelist()) != sorted(expected):
                raise ValueError("Unexpected zip members.")
            packaged.extractall(directory)
    else:
        with tarfile.open(archive, "r:gz") as packaged:
            if sorted(packaged.getnames()) != sorted(expected) or not all(
                member.isfile() for member in packaged.getmembers()
            ):
                raise ValueError("Unexpected tar members.")
            packaged.extractall(directory, filter="data")
    manifest = "".join(
        f"{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n"
        for name in sorted(expected - {"SHA256SUMS"})
    )
    if (directory / "SHA256SUMS").read_text() != manifest:
        raise ValueError("Packaged file checksums differ.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--address-cli", type=Path)
    parser.add_argument("--fast-threads", type=int)
    args = parser.parse_args()
    if args.address_cli:
        encoded = subprocess.check_output(
            [args.address_cli.resolve()], text=True, timeout=15,
            input=json.dumps({"action": "encode", "network": NETWORK, "address_hex": "01" + "00" * 1231}),
        )
        if json.loads(encoded)["full_address"] != ADDRESS:
            raise ValueError("Synthetic address differs from the native wallet codec.")
    windows = os.name == "nt"
    launcher = "start.cmd" if windows else "start.sh"
    binary = "siworld-pool-hash.exe" if windows else "siworld-pool-hash"
    with tempfile.TemporaryDirectory(prefix="siworld release ") as temporary:
        directory = Path(temporary)
        unpack(args.archive, directory, launcher, binary)
        digest = subprocess.check_output(
            [directory / binary], timeout=30,
            input=f"{JOB['epoch_key']} {JOB['id']} {JOB['nonce_start']}\n".encode("ascii"),
        )
        if digest != (DIGEST + "\n").encode("ascii"):
            raise ValueError("Packaged RandomX executable failed the known vector.")
        with HTTPServer(("127.0.0.1", 0), Fixture) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                command = [str(directory / launcher)]
                if windows:
                    command[:0] = [os.environ.get("COMSPEC", "cmd.exe"), "/D", "/C", "call"]
                command += [ADDRESS, "--url", f"http://127.0.0.1:{server.server_port}", "--once"]
                if args.fast_threads is not None:
                    command += ["--fast-threads", str(args.fast_threads)]
                output = subprocess.check_output(
                    command, text=True, timeout=210 if args.fast_threads is not None else 45,
                )
                if json.loads(output) != SHARE or Fixture.calls != ["/v1/job", "/v1/share"]:
                    raise ValueError("Packaged launcher did not accept exactly one fixture share.")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
