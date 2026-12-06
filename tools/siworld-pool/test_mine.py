from argparse import Namespace
from contextlib import contextmanager, redirect_stdout
from io import BytesIO, StringIO
import json
from ssl import SSLCertVerificationError
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError, URLError

from mine import mine_jobs, post
from test_pool import ADDRESS_A, GENESIS, HEADER, KEY, NETWORK, NETWORK_TARGET, TARGET


URL = "https://pool.example"


def response(payload):
    return BytesIO(json.dumps(payload).encode())


def http_error(code, reason):
    return HTTPError(URL, code, reason, {}, response({"error": reason}))


class MinerTest(unittest.TestCase):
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
                         hash_cli="test", once=True)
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
        with (patch("mine.build_opener", return_value=opener), patch("mine.time.sleep") as sleep,
              patch("mine.search", search), redirect_stdout(output)):
            try:
                mine_jobs(args, None)
            except ValueError as error:
                self.fail(f"the miner exited instead of requesting a fresh job: {error}")
        self.assertEqual(json.loads(output.getvalue()), {"status": "share", "sequence": 9})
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

    def test_success_response_must_match_the_protocol(self):
        for payload in ([], {"status_code": 503}):
            with self.subTest(payload=payload):
                opener = Mock()
                opener.open.return_value = response(payload)
                with self.assertRaisesRegex(ValueError, "invalid_pool_response"):
                    post(opener, URL, "job", {"address": ADDRESS_A})
