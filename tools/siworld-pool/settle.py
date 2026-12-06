"""Freeze a Voyager allocation draft from an operator's verified evidence.

The operator attests that one current native chain view binds the job ID
(the header's PoW seed) and nonce to the exact accepted block, receipt and
certificate. The operator also verifies the pool's SIP reward ownership,
amount and unlock height locally. Use the earliest outstanding canonical
winner. The command checks the attestation against the ledger and freezes
the allocations. It does not verify chain proofs, sign or send a payment.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import stat

from fees import ensure_fee_schema
from pool import Pool, hex_string, small_json


ATTESTATION_KIND = 'siworld-voyager-round-v1'
HASH_FIELDS = (
    'network', 'genesis', 'job_id', 'parent_id', 'block_id', 'receipt_sha256',
    'head_id', 'checkpoint_id', 'authorization_id', 'certificate_sha256',
)
HEIGHT_FIELDS = ('block_height', 'unlock_height', 'head_height', 'checkpoint_height', 'authorization_height')


def check_attestation(row):
    fields = {*HASH_FIELDS, *HEIGHT_FIELDS, 'kind', 'nonce', 'reward_commitment', 'reward_atoms'}
    if (not isinstance(row, dict) or row.keys() != fields or row['kind'] != ATTESTATION_KIND
            or any(not hex_string(row[key], 64) for key in HASH_FIELDS)
            or not hex_string(row['nonce'], 16) or not hex_string(row['reward_commitment'], 96)
            or any(type(row[key]) is not int or not 0 < row[key] < 2**63 for key in HEIGHT_FIELDS)):
        raise ValueError('invalid attestation fields')
    amount = row['reward_atoms']
    if (not isinstance(amount, str) or not 1 <= len(amount) <= 20 or not amount.isascii()
            or not amount.isdecimal() or amount.startswith('0') or not int(amount) < 2**64):
        raise ValueError('invalid reward amount')

    block, unlock, head, checkpoint, authorization = (row[key] for key in HEIGHT_FIELDS)
    if unlock != block + 24 or head < unlock:
        raise ValueError('reward maturity is not established at the attested head')
    if checkpoint < block or authorization < checkpoint + 24 or authorization > head:
        raise ValueError('checkpoint coverage is not established at the attested head')

    ids_by_height = {}
    for height, key in ((block, 'block_id'), (checkpoint, 'checkpoint_id'),
                        (authorization, 'authorization_id'), (head, 'head_id')):
        if ids_by_height.setdefault(height, row[key]) != row[key]:
            raise ValueError('attestation block identities conflict at the same height')
    if len(set(ids_by_height.values())) != len(ids_by_height):
        raise ValueError('attestation block identity repeats at different heights')


class SettlementLedger:
    # Reuse the gateway's allocation rule without starting it or creating a ledger.
    candidate = Pool.candidate
    preview = Pool.preview
    preview_detail = Pool.preview_detail

    def __init__(self, database):
        self.db = database

    def freeze(self, evidence):
        if self.db.execute('SELECT network, genesis FROM chain WHERE singleton = 1').fetchone() != (
            evidence['network'], evidence['genesis'],
        ):
            raise ValueError('attestation does not match the ledger chain pin')
        job, nonce = evidence['job_id'], evidence['nonce']
        winner = self.candidate(job)
        if winner is None or winner[1] != nonce:
            raise ValueError('attestation does not match the winning candidate')
        sequence = winner[0]
        raw = self.db.execute('SELECT payload FROM templates WHERE id = ?', (job,)).fetchone()
        template = json.loads(raw[0]) if raw is not None else None
        binding = (
            ('id', 'job_id'), ('height', 'block_height'), ('parent', 'parent_id'),
            ('network', 'network'), ('genesis', 'genesis'),
        )
        if not isinstance(template, dict) or any(
            template.get(key) != evidence[field] for key, field in binding
        ):
            raise ValueError('attestation does not match the stored template')
        ensure_fee_schema(self.db)
        self.db.execute('''
            CREATE TABLE IF NOT EXISTS settlement_drafts (
                winner_seq INTEGER PRIMARY KEY REFERENCES shares(seq),
                after_seq INTEGER NOT NULL,
                block_height INTEGER NOT NULL UNIQUE,
                block_id TEXT NOT NULL UNIQUE,
                reward_commitment TEXT NOT NULL UNIQUE,
                attestation TEXT NOT NULL,
                result TEXT NOT NULL
            )
        ''')
        stored = self.db.execute('''
            SELECT attestation, result FROM settlement_drafts
            WHERE winner_seq = ? OR block_height = ? OR block_id = ? OR reward_commitment = ?
        ''', (sequence, evidence['block_height'], evidence['block_id'], evidence['reward_commitment'])).fetchone()
        attestation = json.dumps(evidence, sort_keys=True, separators=(',', ':'))
        if stored is not None:
            if stored[0] != attestation:
                raise ValueError('attestation conflicts with a frozen draft')
            return json.loads(stored[1])

        previous = self.db.execute('''
            SELECT winner_seq, block_height, attestation FROM settlement_drafts
            ORDER BY winner_seq DESC LIMIT 1
        ''').fetchone()
        after = previous[0] if previous else 0
        if previous is not None:
            if sequence <= after or evidence['block_height'] <= previous[1]:
                raise ValueError('candidate is out of settlement order')
            floor = json.loads(previous[2])
            if (evidence['checkpoint_height'] < floor['checkpoint_height']
                    or (evidence['checkpoint_height'] == floor['checkpoint_height']
                        and evidence['checkpoint_id'] != floor['checkpoint_id'])):
                raise ValueError('attestation conflicts with the frozen checkpoint floor')

        detail = self.preview_detail(job, nonce, after, int(evidence['reward_atoms']))
        result = {
            'mode': 'allocation_draft', 'block_id': evidence['block_id'],
            'winner_sequence': sequence, 'after_sequence': after,
            'gross_reward_atoms': evidence['reward_atoms'], 'fee_atoms': str(detail['fee_atoms']),
            'fee_breakdown': detail['fee_breakdown'],
            'allocations_in_atoms': {
                address: str(amount) for address, amount in detail['allocations_in_atoms'].items()
            },
        }
        self.db.execute('INSERT INTO settlement_drafts VALUES (?, ?, ?, ?, ?, ?, ?)', (
            sequence, after, evidence['block_height'], evidence['block_id'], evidence['reward_commitment'],
            attestation, json.dumps(result, sort_keys=True, separators=(',', ':')),
        ))
        return result


def freeze_draft(directory, attestation):
    info = directory.lstat()
    if (not directory.is_absolute() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('ledger directory must be absolute, owner-controlled and mode 0700')
    evidence = small_json(attestation)
    check_attestation(evidence)

    path = directory / 'pool.sqlite3'
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise ValueError('ledger must be an existing owner-controlled regular database')
    with closing(sqlite3.connect(path.as_uri() + '?mode=rw', uri=True)) as database:
        database.execute('PRAGMA foreign_keys = ON')
        with database:
            database.execute('BEGIN IMMEDIATE')
            return SettlementLedger(database).freeze(evidence)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--directory', type=Path, required=True, help='absolute existing pool mailbox directory')
    parser.add_argument('--attestation', type=Path, required=True, help='owner-only mode 0600 JSON file')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = freeze_draft(args.directory, args.attestation)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(str(error))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
