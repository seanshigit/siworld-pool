from argparse import Namespace
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from http.client import IncompleteRead
from io import BytesIO, StringIO
import json
from pathlib import Path
from ssl import SSLCertVerificationError
import subprocess
import sys
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError, URLError

from mine import fast_worker, light_nonces, main, mine_jobs, post


URL = "https://pool.example"
NETWORK = "11" * 32
GENESIS = "22" * 32
HEADER = "33" * 32
KEY = "44" * 32
TARGET = "80" + "00" * 31
NETWORK_TARGET = "40" + "00" * 31
ADDRESS_A = "sivf1" + "a" * 2037


def response(payload):
    return BytesIO(json.dumps(payload).encode())


def http_error(code, reason):
    return HTTPError(URL, code, reason, {}, response({"error": reason}))


class MinerTest(unittest.TestCase):
    def test_fast_worker_uses_lf_on_every_platform(self):
        process = Mock()
        with patch('mine.hash_process') as start:
            start.return_value.__enter__.return_value = process
            with fast_worker('siworld-pool-hash', 2) as worker:
                self.assertIs(worker, process)
                process.stdin.reconfigure.assert_called_once_with(newline="\n")

    def test_client_import_does_not_load_unix_gateway(self):
        script = '''
import builtins
import subprocess

original = builtins.__import__
def platform_import(name, *args, **kwargs):
    if name in ('fcntl', 'pool'):
        raise ImportError('server module unavailable on this device')
    return original(name, *args, **kwargs)
builtins.__import__ = platform_import
import mine
'''
        result = subprocess.run([sys.executable, '-c', script], cwd=Path(__file__).parent,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_cli_rejects_setup_errors_before_connecting(self):
        base = ['mine.py', '--address', ADDRESS_A, '--network', NETWORK, '--genesis', GENESIS]
        for url, executable, explanation in (
            (URL, '/nonexistent/siworld-pool-hash', 'RandomX worker'),
            (URL + ':no-port', sys.executable, 'valid HTTPS'),
        ):
            with self.subTest(url=url), patch('sys.argv', [*base, '--url', url, '--hash-cli', executable]):
                output = StringIO()
                with (patch('mine.mine') as mine, redirect_stderr(output),
                      self.assertRaises(SystemExit) as failure):
                    main()
                self.assertEqual(failure.exception.code, 2)
                mine.assert_not_called()
                self.assertIn(explanation, output.getvalue())

    def test_transient_requests_retry_with_capped_delay(self):
        lease = {"address": ADDRESS_A}
        opener = Mock()
        opener.open.side_effect = [
            http_error(429, "rate_limited"), http_error(502, "bad_gateway"),
            URLError(ConnectionRefusedError()), http_error(503, "job_unavailable"),
            TimeoutError(), http_error(504, "gateway_timeout"), ConnectionResetError(),
            response({"lease": "01" * 16}),
        ]
        with patch("mine.time.sleep") as sleep:
            self.assertEqual(post(opener, URL, "job", lease), {"lease": "01" * 16})
        self.assertEqual(sleep.call_args_list, [call(n) for n in (2, 4, 8, 16, 30, 30, 30)])
        self.assertEqual(
            [json.loads(attempt.args[0].data) for attempt in opener.open.call_args_list],
            [lease] * 8,
        )

    def test_stale_share_discards_old_search_after_retry(self):
        args = Namespace(url=URL, address=ADDRESS_A, network=NETWORK, genesis=GENESIS,
                         hash_cli="test", once=True, status=True)
        job = {"id": HEADER, "epoch_key": KEY, "share_target": TARGET,
               "network": NETWORK, "genesis": GENESIS, "parent": '55' * 32,
               "network_target": NETWORK_TARGET, "height": 100,
               "nonce_count": 4, "lease": "aa" * 16, "nonce_start": "0000000000000000"}
        fresh = dict(job, id="66" * 32, lease="bb" * 16, nonce_start="0000000000001000")
        opener = Mock()
        opener.open.side_effect = [
            response(job), http_error(503, "verifier_unavailable"),
            http_error(409, "stale_job"), response(fresh), response({"status": "share", "sequence": 9}),
        ]
        closed = []

        @contextmanager
        def search(_executable, current, _worker):
            try:
                yield iter((current["nonce_start"], "0000000000000001"))
            finally:
                closed.append(current["lease"])

        output = StringIO()
        status = StringIO()
        with (patch("mine.build_opener", return_value=opener), patch("mine.time.sleep") as sleep,
              patch("mine.search", search), redirect_stdout(output), redirect_stderr(status)):
            try:
                mine_jobs(args, None)
            except ValueError as error:
                self.fail(f"the miner exited instead of requesting a fresh job: {error}")
        self.assertEqual(json.loads(output.getvalue()), {"status": "share", "sequence": 9})
        self.assertIn("low-memory mode", status.getvalue())
        self.assertIn("Retrying in 2s", status.getvalue())
        self.assertNotIn(ADDRESS_A, status.getvalue())
        sleep.assert_called_once_with(2)
        self.assertEqual(closed, ["aa" * 16, "bb" * 16])
        self.assertEqual([json.loads(attempt.args[0].data) for attempt in opener.open.call_args_list], [
            {"address": ADDRESS_A}, {"lease": "aa" * 16, "nonce": "0000000000000000"},
            {"lease": "aa" * 16, "nonce": "0000000000000000"},
            {"address": ADDRESS_A}, {"lease": "bb" * 16, "nonce": "0000000000001000"},
        ])

    def test_address_and_authentication_errors_are_not_retried(self):
        args = Namespace(url=URL, address=ADDRESS_A, network=NETWORK, genesis=GENESIS, once=True)
        for code, reason in ((400, "invalid_address"), (401, "unauthorized"), (403, "forbidden")):
            with self.subTest(code=code):
                opener = Mock()
                opener.open.side_effect = [http_error(code, reason)]
                with (patch("mine.build_opener", return_value=opener), patch("mine.time.sleep") as sleep,
                      self.assertRaisesRegex(ValueError, reason)):
                    mine_jobs(args, None)
                sleep.assert_not_called()

    def test_tls_verification_failure_is_not_retried(self):
        opener = Mock()
        opener.open.side_effect = URLError(SSLCertVerificationError())
        with (patch("mine.time.sleep") as sleep,
              self.assertRaisesRegex(ValueError, "TLS certificate verification failed")):
            post(opener, URL, "job", {"address": ADDRESS_A})
        sleep.assert_not_called()

    def test_interrupted_response_retries_same_share(self):
        opener = Mock()
        opener.open.side_effect = [IncompleteRead(b'{"status":'), response({"status": "share", "sequence": 8})]
        with patch("mine.time.sleep") as sleep:
            self.assertEqual(post(opener, URL, "share", {"lease": "aa" * 16, "nonce": "01" * 8}),
                             {"status": "share", "sequence": 8})
        sleep.assert_called_once_with(2)
        self.assertEqual(opener.open.call_args_list[0], opener.open.call_args_list[1])

    def test_unreachable_share_yields_to_fresh_job_after_bounded_retries(self):
        args = Namespace(url=URL, address=ADDRESS_A, network=NETWORK, genesis=GENESIS,
                         hash_cli="test", once=True)
        job = {"id": HEADER, "epoch_key": KEY, "share_target": TARGET, "network": NETWORK,
               "genesis": GENESIS, "nonce_count": 1, "lease": "aa" * 16, "nonce_start": "00" * 8}
        fresh = dict(job, id="66" * 32, lease="bb" * 16, nonce_start="00" * 7 + "01")
        opener = Mock()
        opener.open.side_effect = [response(job), *[TimeoutError()] * 4,
                                   response(fresh), response({"status": "share", "sequence": 9})]

        @contextmanager
        def search(_executable, work, _worker):
            yield iter((work['nonce_start'],))

        output = StringIO()
        with (patch("mine.build_opener", return_value=opener), patch("mine.time.sleep") as sleep,
              patch("mine.search", search), redirect_stdout(output)):
            try:
                mine_jobs(args, None)
            except ValueError as error:
                self.fail(f"the miner exited instead of requesting new work: {error}")
        self.assertEqual(sleep.call_args_list, [call(2), call(4), call(8)])
        self.assertEqual(json.loads(output.getvalue()), {"status": "share", "sequence": 9})
        self.assertEqual(opener.open.call_args_list[-2].args[0].full_url, URL + '/v1/job')

    def test_silent_worker_times_out_and_is_terminated(self):
        with subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(0.7)'],
                              stdout=subprocess.PIPE, text=True) as worker:
            with (patch('mine.WORKER_RESPONSE_TIMEOUT', 0.2, create=True),
                  self.assertRaisesRegex(ValueError, 'RandomX worker stopped responding')):
                list(light_nonces(worker))
            self.assertNotEqual(worker.wait(timeout=2), 0)

    def test_success_response_must_match_the_protocol(self):
        for payload in ([], {"status_code": 503}):
            with self.subTest(payload=payload):
                opener = Mock()
                opener.open.return_value = response(payload)
                with self.assertRaisesRegex(ValueError, "invalid_pool_response"):
                    post(opener, URL, "job", {"address": ADDRESS_A})
        opener.open.return_value = BytesIO(b'{"valid_prefix":true}' + b' ' * 4096)
        with self.assertRaisesRegex(ValueError, 'invalid_pool_response'):
            post(opener, URL, 'job', {'address': ADDRESS_A})
