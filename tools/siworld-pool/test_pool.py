import json
import os
import time
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pool import Pool, Rejected, write_json


NETWORK = '11' * 32
GENESIS = '22' * 32
HEADER = '33' * 32
KEY = '44' * 32
TARGET = '80' + '00' * 31
NETWORK_TARGET = '40' + '00' * 31
ADDRESS_A = 'sivf1' + 'a' * 2037
ADDRESS_B = 'sivf1' + 'b' * 2037


class PoolTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.job = {
            "id": HEADER, "genesis": GENESIS, "network": NETWORK, "height": 100,
            "parent": '55' * 32, "epoch_key": KEY, "network_target": NETWORK_TARGET,
        }
        self.publish_job()
        self.hashes = {}

        def verify(key, seed, nonce):
            self.assertEqual((key, seed), (KEY, self.job["id"]))
            return self.hashes[nonce]

        self.pool = Pool(self.path, NETWORK, GENESIS, TARGET, verify, lambda address: True)
        self.addCleanup(self.pool.db.close)

    def publish_job(self):
        write_json(self.path / "job.json", self.job)

    def share(self, lease, nonce, digest):
        self.hashes[nonce] = digest
        return self.pool.submit(lease["lease"], nonce)

    def test_two_miners_get_disjoint_ranges_and_share_credit(self):
        alice = self.pool.issue(ADDRESS_A)
        bob = self.pool.issue(ADDRESS_B)
        self.assertEqual(alice["nonce_start"], "0000000000000000")
        self.assertEqual(bob["nonce_start"], "0000000000001000")
        with self.assertRaisesRegex(Rejected, "outside_nonce_range"):
            self.pool.submit(bob["lease"], alice["nonce_start"])
        with self.assertRaisesRegex(Rejected, "low_difficulty"):
            self.share(alice, alice["nonce_start"], TARGET)
        self.assertEqual(self.share(alice, alice["nonce_start"], '50' + '00' * 31)["status"], "share")
        self.assertEqual(self.share(bob, bob["nonce_start"], '60' + '00' * 31)["status"], "share")
        with self.assertRaisesRegex(Rejected, "duplicate_share"):
            self.pool.submit(alice["lease"], alice["nonce_start"])
        self.assertFalse((self.path / "solution.json").exists())

    def test_tracks_miner_activity_only_when_a_lease_or_share_is_accepted(self):
        now = int(time.time())
        with patch("pool.time.time", return_value=now):
            lease = self.pool.issue(ADDRESS_A)
        query = "SELECT last_job, last_share FROM worker_activity WHERE address = ?"
        self.assertEqual(self.pool.db.execute(query, (ADDRESS_A,)).fetchone(), (now, None))
        with patch("pool.time.time", return_value=now + 2):
            with self.assertRaisesRegex(Rejected, "low_difficulty"):
                self.share(lease, lease["nonce_start"], TARGET)
        self.assertEqual(self.pool.db.execute(query, (ADDRESS_A,)).fetchone(), (now, None))
        with patch("pool.time.time", return_value=now + 4):
            self.share(lease, lease["nonce_start"], '50' + '00' * 31)
        with patch("pool.time.time", return_value=now + 6):
            with self.assertRaisesRegex(Rejected, "duplicate_share"):
                self.share(lease, lease["nonce_start"], '50' + '00' * 31)
        self.assertEqual(self.pool.db.execute(query, (ADDRESS_A,)).fetchone(), (now, now + 4))

    def test_reopening_legacy_ledger_preserves_credited_shares_and_unknown_activity(self):
        lease = self.pool.issue(ADDRESS_A)
        self.share(lease, lease["nonce_start"], '50' + '00' * 31)
        self.pool.db.execute("DROP TABLE worker_activity")
        self.pool.db.commit()
        self.pool.db.close()
        reopened = Pool(self.path, NETWORK, GENESIS, TARGET, None, None)
        self.addCleanup(reopened.db.close)
        self.assertEqual(reopened.db.execute("SELECT COUNT(*) FROM worker_activity").fetchone(), (0,))
        self.assertEqual(reopened.db.execute("SELECT seq, address FROM shares").fetchone(), (1, ADDRESS_A))

    def test_network_candidate_is_persisted_and_recovered(self):
        alice = self.pool.issue(ADDRESS_A)
        self.assertEqual(self.share(alice, alice["nonce_start"], NETWORK_TARGET)["status"], "share")
        bob = self.pool.issue(ADDRESS_B)
        nonce = bob["nonce_start"]
        self.assertEqual(self.share(bob, nonce, '30' + '00' * 31)["status"], "candidate")
        expected = {"job_id": HEADER, "nonce": nonce}
        self.assertEqual(json.loads((self.path / "solution.json").read_text()), expected)
        (self.path / "solution.json").unlink()
        reopened = Pool(self.path, NETWORK, GENESIS, TARGET, None, None)
        self.addCleanup(reopened.db.close)
        reopened.publish_candidate()
        self.assertEqual(json.loads((self.path / "solution.json").read_text()), expected)
        self.assertEqual(reopened.preview(HEADER, nonce, 0, 11), {ADDRESS_A: 6, ADDRESS_B: 5})

    def test_stale_job_or_wrong_genesis_fails_closed(self):
        lease = self.pool.issue(ADDRESS_A)
        self.job["id"] = '77' * 32
        self.publish_job()
        with self.assertRaisesRegex(Rejected, "stale_job"):
            self.pool.submit(lease["lease"], lease["nonce_start"])
        self.job["genesis"] = '66' * 32
        self.publish_job()
        with self.assertRaisesRegex(Rejected, "wrong_chain"):
            self.pool.issue(ADDRESS_A)

    def test_new_job_discards_old_leases_and_preserves_credited_shares(self):
        old = self.pool.issue(ADDRESS_A)
        nonce = old["nonce_start"]
        self.assertEqual(self.share(old, nonce, '30' + '00' * 31)["status"], "candidate")
        self.job["id"] = '77' * 32
        self.publish_job()
        current = self.pool.issue(ADDRESS_B)
        self.assertEqual(self.pool.db.execute("SELECT token FROM leases").fetchall(), [(current["lease"],)])
        self.assertEqual(self.pool.preview(HEADER, nonce, 0, 11), {ADDRESS_A: 11})
        with self.assertRaisesRegex(Rejected, "stale_job"):
            self.pool.submit(old["lease"], nonce)

    def test_dead_node_stops_job_issuance(self):
        lease = self.pool.issue(ADDRESS_A)
        expired = time.time() - 60
        os.utime(self.path / "job.json", (expired, expired))
        with self.assertRaisesRegex(Rejected, "job_unavailable"):
            self.pool.issue(ADDRESS_B)
        with self.assertRaisesRegex(Rejected, "job_unavailable"):
            self.pool.submit(lease["lease"], lease["nonce_start"])

    def test_job_rotation_while_hashing_rejects_the_share(self):
        def rotate(key, seed, nonce):
            self.job["id"] = '77' * 32
            self.publish_job()
            return '00' * 32

        lease = self.pool.issue(ADDRESS_A)
        self.pool.verify = rotate
        with self.assertRaisesRegex(Rejected, "stale_job"):
            self.pool.submit(lease["lease"], lease["nonce_start"])
        self.assertFalse((self.path / "solution.json").exists())


if __name__ == "__main__":
    unittest.main()
