import base64
from contextlib import closing
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest


ORIGIN = 'https://pool.example'
PASSWORD = 'test-only-operator-credential'
AUTH = 'Basic ' + base64.b64encode(f'operator:{PASSWORD}'.encode()).decode()
NETWORK = '11' * 32
GENESIS = '22' * 32
ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'


def address(index):
    return 'sivf1' + ALPHABET[index // 32] + ALPHABET[index % 32] + 'a' * 2025 + 'b' * 10


class AdminTest(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.directory = Path(private.name).resolve()
        self.ledger = self.directory / 'pool.sqlite3'
        self.html = self.directory / 'admin.html'
        self.html.write_text('<!doctype html><title>Pool operator</title>')
        self.password_hash = self.directory / 'password.sha256'
        self.password_hash.write_text(hashlib.sha256(PASSWORD.encode()).hexdigest() + '\n')
        self.password_hash.chmod(0o600)

    def command(self):
        return [sys.executable, '-B', str(Path(__file__).with_name('admin.py')),
                '--directory', str(self.directory), '--html-file', str(self.html),
                '--password-hash-file', str(self.password_hash), '--origin', ORIGIN, '--port', '0']

    def create_ledger(self, workers=3):
        now = int(time.time())
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.executescript('''
                CREATE TABLE chain (singleton INTEGER PRIMARY KEY, network TEXT, genesis TEXT);
                CREATE TABLE workers (address TEXT PRIMARY KEY);
                CREATE TABLE worker_activity (address TEXT PRIMARY KEY, last_job INTEGER, last_share INTEGER);
                CREATE TABLE shares (seq INTEGER PRIMARY KEY, address TEXT);
                CREATE INDEX shares_by_worker ON shares(address);
            ''')
            db.execute('INSERT INTO chain VALUES (1, ?, ?)', (NETWORK, GENESIS))
            db.executemany('INSERT INTO workers VALUES (?)', ((address(i),) for i in range(workers)))
            db.executemany('INSERT INTO worker_activity VALUES (?, ?, ?)', (
                (address(0), now - 700, now - 650), (address(2), now - 25, now - 1),
            ))
            db.executemany('INSERT INTO shares VALUES (?, ?)', ((1, address(1)), (2, address(2)), (3, address(2))))
        self.ledger.chmod(0o600)

    def start(self, workers=3):
        self.create_ledger(workers)
        process = subprocess.Popen(self.command(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def stop():
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            process.stdout.close()
            process.stderr.close()

        self.addCleanup(stop)
        self.assertTrue(select.select([process.stdout], [], [], 5)[0], 'admin did not start')
        output = process.stdout.readline().strip()
        self.assertIn('127.0.0.1:', output, process.stderr.read() if not output else output)
        self.port = int(output.rsplit(':', 1)[1])

    def request(self, method, path, body=None, headers=None, auth=AUTH):
        request_headers = headers.copy() if headers else {}
        if auth:
            request_headers['Authorization'] = auth
        connection = HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            content = response.read()
            if response.headers.get_content_type() == 'application/json':
                content = json.loads(content)
            return response.status, response.headers, content
        finally:
            connection.close()

    def test_existing_private_ledger_is_required(self):
        result = subprocess.run(self.command(), text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('ledger', result.stderr)
        self.assertFalse(self.ledger.exists())
        self.ledger.touch(mode=0o600)
        result = subprocess.run(self.command(), text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.ledger.stat().st_size, 0)

    def test_startup_rejects_public_hash_or_writable_page(self):
        self.create_ledger()
        self.password_hash.chmod(0o644)
        result = subprocess.run(self.command(), text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('owner-only', result.stderr)
        self.password_hash.chmod(0o400)
        self.html.chmod(0o666)
        result = subprocess.run(self.command(), text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('owner-controlled', result.stderr)

    def test_basic_auth_and_public_fee_have_separate_scopes(self):
        self.start()
        for auth in (None, 'Basic !', 'Basic ' + base64.b64encode(b'operator:wrong-password').decode(),
                     'Basic ' + base64.b64encode(f'guest:{PASSWORD}'.encode()).decode()):
            with self.subTest(auth=auth):
                code, headers, _ = self.request('GET', '/admin/api/status', auth=auth)
                self.assertEqual(code, 401)
                self.assertTrue(headers['WWW-Authenticate'].startswith('Basic '))
                self.assertEqual(headers['Cache-Control'], 'no-store')
        for route in ('/admin', '/admin/'):
            code, headers, content = self.request('GET', route)
            self.assertEqual(code, 200)
            self.assertIn(b'Pool operator', content)
            self.assertEqual(headers['X-Frame-Options'], 'DENY')
            self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
            self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        code, headers, fee = self.request('GET', '/v1/fee', auth=None)
        self.assertEqual((code, fee), (200, {'bps': 0}))
        self.assertNotIn('WWW-Authenticate', headers)
        self.assertEqual(self.request('OPTIONS', '/admin/api/fee')[0], 405)
        self.assertEqual(self.request('POST', '/v1/fee', auth=None)[0], 405)

    def test_fee_update_requires_a_bounded_same_origin_json_request(self):
        self.start()
        headers = {'Content-Type': 'application/json', 'X-SIWORLD-Admin': '1', 'Origin': ORIGIN}
        body = json.dumps({'bps': 175, 'expected_revision': 0})
        self.assertEqual(self.request('POST', '/admin/api/fee', body, headers, auth=None)[0], 401)
        for changes, expected in (({'X-SIWORLD-Admin': '0'}, 403),
                                  ({'Origin': 'https://wrong.example'}, 403),
                                  ({'Content-Type': 'text/plain'}, 415)):
            self.assertEqual(self.request('POST', '/admin/api/fee', body, headers | changes)[0], expected)
        for bad in (' ' * 4097, '{"bps":200,"bps":175,"expected_revision":0}',
                    '{"bps":true,"expected_revision":0}', '{"bps":175,"expected_revision":0,"x":1}',
                    '{"bps":10001,"expected_revision":0}'):
            self.assertEqual(self.request('POST', '/admin/api/fee', bad, headers)[0], 400)
        self.assertEqual(self.request('GET', '/v1/fee', auth=None)[2], {'bps': 0})
        code, response_headers, payload = self.request('POST', '/admin/api/fee', body, headers)
        self.assertEqual(code, 200)
        self.assertNotIn('Access-Control-Allow-Origin', response_headers)
        self.assertEqual(payload['fee']['bps'], 175)
        self.assertEqual(payload['fee']['revision'], 1)
        self.assertEqual(payload['fee']['effective_after_sequence'], 3)
        self.assertEqual(self.request('POST', '/admin/api/fee', body, headers)[0], 409)
        no_origin = {key: value for key, value in headers.items() if key != 'Origin'}
        same_fee = json.dumps({'bps': 175, 'expected_revision': 1})
        self.assertEqual(self.request('POST', '/admin/api/fee', same_fee, no_origin)[2], payload)
        self.assertEqual(self.request('GET', '/v1/fee', auth=None)[2], {'bps': 175})

    def test_worker_status_is_ordered_paginated_and_legacy_rows_are_private(self):
        self.start(workers=51)
        code, _, first = self.request('GET', '/admin/api/status?page=1')
        self.assertEqual(code, 200)
        self.assertEqual((first['page'], first['page_size']), (1, 50))
        self.assertEqual(first['counts'], {'total': 51, 'active': 1})
        self.assertEqual(first['activity_window_seconds'], 600)
        active, inactive = first['miners'][:2]
        legacy_id = hashlib.sha256(address(1).encode()).hexdigest()
        legacy = next(row for row in first['miners'] if row['id'] == legacy_id)
        self.assertEqual([row['status'] for row in (active, inactive, legacy)], ['active', 'inactive', 'unknown'])
        self.assertEqual([row['share_count'] for row in (active, inactive, legacy)], [2, 0, 1])
        self.assertEqual(active['address'], address(2)[:12] + '…' + address(2)[-10:])
        self.assertEqual((legacy['last_job_at'], legacy['last_share_at']), (None, None))
        self.assertNotIn(address(2), json.dumps(first))
        self.assertEqual(self.request('GET', '/admin/api/status')[2]['miners'][0]['id'], active['id'])
        second = self.request('GET', '/admin/api/status?page=2')[2]
        self.assertEqual(len(second['miners']), 1)
        self.assertNotIn(second['miners'][0]['id'], {row['id'] for row in first['miners']})
        self.assertEqual(self.request('GET', '/admin/api/status?page=0')[0], 400)
