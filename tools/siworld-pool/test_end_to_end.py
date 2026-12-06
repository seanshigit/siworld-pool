"""Run two actual miners and rehash their work through the loopback gateway."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from pool import write_json
from test_pool import NETWORK, GENESIS, HEADER, KEY


ROOT = Path(__file__).resolve().parent
HASH = os.environ.get("SIWORLD_TEST_HASH_CLI")
ADDRESS = os.environ.get("SIWORLD_TEST_ADDRESS_CLI")


@unittest.skipUnless(HASH and ADDRESS, "set SIWORLD_TEST_HASH_CLI and SIWORLD_TEST_ADDRESS_CLI")
class MiningSmokeTest(unittest.TestCase):
    def address(self, index):
        payload = {"action": "encode", "network": NETWORK, "address_hex": f"{index:02x}" + '00' * 1231}
        raw = subprocess.check_output([ADDRESS], input=json.dumps(payload), encoding="utf-8", timeout=10)
        return json.loads(raw)["full_address"]

    def test_real_workers_and_candidate_handoff(self):
        alice, bob = [self.address(index) for index in (1, 2)]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            job = {
                "id": HEADER, "genesis": GENESIS, "network": NETWORK, "height": 100,
                "parent": '55' * 32, "epoch_key": KEY, "network_target": '0' * 63 + '1',
            }
            write_json(directory / "job.json", job)
            server = subprocess.Popen(
                [sys.executable, ROOT / "pool.py", "--directory", directory, "--network", NETWORK,
                 "--genesis", GENESIS, "--share-target", "ff" * 32, "serve", "--port", "0",
                 "--hash-cli", HASH, "--address-cli", ADDRESS],
                stdout=subprocess.PIPE, text=True,
            )
            try:
                self.assertTrue(select.select([server.stdout], [], [], 15)[0], "gateway did not start")
                message = server.stdout.readline()
                self.assertIn("http://127.0.0.1:", message)
                url = message.strip().split()[-1]

                def mine(address):
                    raw = subprocess.check_output(
                        [sys.executable, ROOT / "mine.py", "--url", url, "--address", address,
                         "--network", NETWORK, "--genesis", GENESIS, "--hash-cli", HASH, "--once"],
                        timeout=35,
                    )
                    return json.loads(raw)

                with ThreadPoolExecutor(max_workers=2) as miners:
                    results = list(miners.map(mine, (alice, bob)))
                self.assertEqual([result["status"] for result in results], ["share", "share"])
                self.assertFalse((directory / "solution.json").exists())
                job.update(id="66" * 32, height=101, network_target="ff" * 32)
                write_json(directory / "job.json", job)
                self.assertEqual(mine(alice)["status"], "candidate")
                saved = json.loads((directory / "solution.json").read_text())
                self.assertEqual(saved["job_id"], job["id"])
                self.assertEqual((directory / "solution.json").stat().st_mode & 0o777, 0o600)
                ledger = sqlite3.connect(directory / "pool.sqlite3")
                try:
                    rows = ledger.execute("SELECT address, nonce, candidate FROM shares ORDER BY seq").fetchall()
                finally:
                    ledger.close()
                self.assertEqual({row[0] for row in rows[:2]}, {alice, bob})
                self.assertEqual({row[1] for row in rows[:2]}, {"0000000000000000", "0000000000001000"})
                self.assertEqual(rows[2], (alice, saved["nonce"], 1))
                preview = subprocess.check_output(
                    [sys.executable, ROOT / "pool.py", "--directory", directory, "--network", NETWORK,
                     "--genesis", GENESIS, "--share-target", "ff" * 32, "preview",
                     "--job", saved["job_id"], "--nonce", saved["nonce"], "--atoms", "11"],
                    timeout=10,
                )
                self.assertEqual(json.loads(preview)["allocations_in_atoms"], {alice: 7, bob: 4})

            finally:
                if server.poll() is None:
                    server.terminate()
                    server.wait(timeout=15)
                server.stdout.close()
