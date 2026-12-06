import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from pool import Pool, write_json
from test_pool import ADDRESS_A, ADDRESS_B, GENESIS, HEADER, KEY, NETWORK, NETWORK_TARGET, TARGET


class SettlementTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve()
        self.pool = Pool(self.path, NETWORK, GENESIS, TARGET, None, lambda address: True)
        self.addCleanup(self.pool.db.close)
        self.attestation = self.append_candidate(HEADER, 100, ordinary_share=True)

    def append_candidate(self, job, height, ordinary_share=False):
        parent = '55' * 32
        write_json(self.path / 'job.json', {
            'id': job, 'parent': parent, 'height': height, 'epoch_key': KEY,
            'network_target': NETWORK_TARGET, 'network': NETWORK, 'genesis': GENESIS,
        })
        alice = self.pool.issue(ADDRESS_A) if ordinary_share else None
        bob = self.pool.issue(ADDRESS_B)
        if alice is not None:
            self.pool.verify = lambda *_: NETWORK_TARGET
            self.pool.submit(alice['lease'], alice['nonce_start'])
        self.pool.verify = lambda *_: '30' + '00' * 31
        self.pool.submit(bob['lease'], bob['nonce_start'])
        return {
            'kind': 'siworld-voyager-round-v1', 'network': NETWORK, 'genesis': GENESIS,
            'job_id': job, 'nonce': bob['nonce_start'], 'parent_id': parent,
            'block_id': f'{height:064x}', 'block_height': height,
            'reward_commitment': f'{height:096x}', 'reward_atoms': '11', 'unlock_height': height + 24,
            'receipt_sha256': '66' * 32, 'head_id': '77' * 32, 'head_height': height + 40,
            'checkpoint_id': '88' * 32, 'checkpoint_height': height + 12,
            'authorization_id': '99' * 32, 'authorization_height': height + 36,
            'certificate_sha256': 'ab' * 32,
        }

    def command(self, evidence=None, *, mode=0o600, raw=None, directory=None):
        path = self.path / 'attestation.json'
        if raw is None:
            write_json(path, self.attestation if evidence is None else evidence)
        else:
            path.write_bytes(raw)
        path.chmod(mode)
        return subprocess.run([
            sys.executable, str(Path(__file__).with_name('settle.py')),
            '--directory', str(directory or self.path), '--attestation', str(path),
        ], capture_output=True, text=True, check=False)

    def result(self, evidence=None):
        process = self.command(evidence)
        self.assertEqual(process.returncode, 0, process.stderr)
        return json.loads(process.stdout)

    def rejected(self, evidence, message):
        process = self.command(evidence)
        self.assertNotEqual(process.returncode, 0, process.stdout)
        self.assertIn(message, process.stderr)

    def test_freezes_preview_weights_once_and_next_round_starts_at_last_winner(self):
        first = self.result()
        self.assertEqual(first['mode'], 'allocation_draft')
        self.assertEqual(first['winner_sequence'], 2)
        self.assertEqual(first['after_sequence'], 0)
        self.assertEqual(first['allocations_in_atoms'], {ADDRESS_A: '6', ADDRESS_B: '5'})
        self.assertEqual(self.result(), first)

        second_input = self.append_candidate('44' * 32, 101)
        second = self.result(second_input)
        self.assertEqual(second['after_sequence'], 2)
        self.assertEqual(second['winner_sequence'], 3)
        self.assertEqual(second['allocations_in_atoms'], {ADDRESS_B: '11'})
        self.assertEqual(self.result(), first)

    def test_requires_existing_ledger_and_checks_candidate_binding(self):
        empty = self.path / 'empty'
        empty.mkdir(mode=0o700)
        self.assertNotEqual(self.command(directory=empty).returncode, 0)
        self.assertFalse((empty / 'pool.sqlite3').exists())
        for changes, error in (
            ({'network': 'fe' * 32}, 'chain pin'),
            ({'genesis': 'fe' * 32}, 'chain pin'),
            ({'block_height': 99, 'unlock_height': 123}, 'template'),
            ({'parent_id': 'fe' * 32}, 'template'),
            ({'nonce': '0000000000000000'}, 'candidate'),
            ({'job_id': 'fe' * 32}, 'candidate'),
        ):
            with self.subTest(changes=changes):
                self.rejected(self.attestation | changes, error)
        self.assertEqual(self.result()['winner_sequence'], 2)

    def test_rejects_uncovered_immature_and_unbounded_owner_input(self):
        for key, replacement, error in (
            ('checkpoint_height', 99, 'checkpoint'),
            ('authorization_height', 135, 'checkpoint'),
            ('head_height', 123, 'maturity'),
            ('unlock_height', 125, 'maturity'),
            ('reward_atoms', '18446744073709551616', 'amount'),
            ('certificate_sha256', 'junk', 'attestation'),
        ):
            with self.subTest(key=key):
                self.rejected(self.attestation | {key: replacement}, error)
        self.assertIn('owner-only', self.command(mode=0o644).stderr)
        self.assertIn('too large', self.command(raw=b' ' * 4097).stderr)
        self.assertEqual(self.result()['winner_sequence'], 2)

    def test_rejects_conflicting_or_out_of_order_drafts_without_partial_write(self):
        first = self.result()
        self.rejected(self.attestation | {'reward_atoms': '12'}, 'frozen')
        self.rejected(self.attestation | {'block_id': 'fe' * 32}, 'frozen')
        second = self.append_candidate('44' * 32, 99)
        self.rejected(second, 'order')
        second = self.append_candidate('45' * 32, 101)
        self.rejected(second | {'reward_commitment': self.attestation['reward_commitment']}, 'frozen')
        with sqlite3.connect(self.path / 'pool.sqlite3') as database:
            self.assertEqual(database.execute('SELECT COUNT(*) FROM settlement_drafts').fetchone(), (1,))
        self.assertEqual(self.result(), first)
