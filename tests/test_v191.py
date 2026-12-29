"""1.9.1: every reply has a size limit, and only a success keeps the heartbeat going"""

import hashlib
import json
import os
import threading
import time
import unittest

from pwfauth import CryptoEnvelope, PwfErrorCodes, PwfHttpError, PwfSecurityError, __version__

from test_client import SECRET, ServerCase

MB = 1024 * 1024
UNKNOWN = {"success": False, "error_code": "SOME_NEW_CODE", "message": "Something new"}
RATE_LIMITED = {"success": False, "error_code": "RATE_LIMITED", "message": "Slow down"}


def _login(h, raw):
    h._reply({"success": True, "session_id": "sess-1", "heartbeat_interval": 30, "user": {
        "license_key": "K-1", "key_type": "days", "expires_at": "2027-01-01T00:00:00Z",
        "days_remaining": 120, "status": "active"}})


def _stream(total, sent):
    """A route that sends `total` bytes in 64 KB pieces with no Content-Length (the body ends when the
    connection closes), as fast as the client reads them; sent["bytes"] counts what got out"""
    def route(h, raw):
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("X-PWF-Signature", "AAAA")
        h.end_headers()
        piece = b"a" * (64 * 1024)
        try:
            while sent["bytes"] < total:
                h.wfile.write(piece)
                sent["bytes"] += len(piece)
        except OSError:
            pass            # the client closed the connection
    return route


class TestVersion(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, "1.10.0")


class TestReplyLimit(ServerCase):
    def test_reply_over_4_mb_is_refused_from_its_content_length(self):
        self.route("/api/app/info.php", lambda h, raw: h._reply(None, raw="a" * (4 * MB + 1)))
        with self.assertRaisesRegex(PwfSecurityError, "too large"):
            self.client().get_app_info()

    def test_reply_of_exactly_4_mb_is_read_and_judged_as_any_reply(self):
        self.route("/api/app/info.php", lambda h, raw: h._reply(None, raw="a" * (4 * MB)))
        with self.assertRaisesRegex(PwfHttpError, "non-JSON"):
            self.client().get_app_info()

    def test_a_4xx_reply_over_4_mb_is_refused_too(self):
        self.route("/api/app/info.php", lambda h, raw: h._reply(None, status=403, raw="a" * (4 * MB + 1)))
        with self.assertRaisesRegex(PwfSecurityError, "too large"):
            self.client().get_app_info()

    def test_a_reply_streaming_past_4_mb_is_refused_and_the_rest_never_downloaded(self):
        sent = {"bytes": 0}
        self.route("/api/app/info.php", _stream(64 * MB, sent))
        with self.assertRaisesRegex(PwfSecurityError, "too large"):
            self.client().get_app_info()
        time.sleep(0.3)
        self.assertLess(sent["bytes"], 32 * MB, f"the server got {sent['bytes']} bytes out")

    def test_a_protected_file_of_several_mb_comes_through(self):
        data = os.urandom(6 * MB)
        self.route("/api/auth/login.php", _login)
        self.route("/api/auth/resource.php", lambda h, raw: h._reply({
            "success": True, "name": "big.pak", "data": __import__("base64").b64encode(data).decode(),
            "sha256": hashlib.sha256(data).hexdigest()}))
        c = self.client()
        c.login("K-1")
        self.assertEqual(c.get_resource("big.pak"), data)

    def test_a_resource_reply_over_24_mb_is_refused(self):
        self.route("/api/auth/login.php", _login)
        self.route("/api/auth/resource.php", lambda h, raw: h._reply(None, raw="a" * (24 * MB + 1)))
        c = self.client()
        c.login("K-1")
        with self.assertRaisesRegex(PwfSecurityError, "too large"):
            c.get_resource("big.pak")


class TestOnlyASuccessIsAnAnswer(ServerCase):
    def run_beats(self, beat, wait=5.0, **kw):
        """Signs in, answers beat n with beat(h, n), and returns (code or None, beats, signed in, client)"""
        count = {"n": 0}

        def route(h, raw):
            count["n"] += 1
            beat(h, count["n"])

        self.route("/api/auth/login.php", _login)
        self.route("/api/auth/heartbeat.php", route)
        c = self.client(heartbeat_seconds=0.02, **kw)
        c.login("K-1")
        ended = threading.Event()
        got = {}
        c.on_session_ended = lambda code, msg: (got.update(code=code), ended.set())
        c.start_heartbeat()
        ended.wait(wait)
        c.stop_heartbeat()
        return got.get("code"), count["n"], c.is_signed_in, c

    def test_an_encrypted_failure_it_does_not_know_ends_after_max_heartbeat_failures(self):
        code, beats, signed_in, _ = self.run_beats(lambda h, n: h._reply(UNKNOWN))
        self.assertEqual(code, PwfErrorCodes.NETWORK_LOST)
        self.assertEqual(beats, 3)
        self.assertFalse(signed_in)

    def test_an_encrypted_server_error_with_no_code_counts_the_same(self):
        code, beats, _, _ = self.run_beats(lambda h, n: h._reply(
            {"success": False, "message": "Something went wrong. Please try again"}, status=500))
        self.assertEqual(code, PwfErrorCodes.NETWORK_LOST)
        self.assertEqual(beats, 3)

    def test_a_success_in_between_starts_the_count_over_and_its_addons_are_taken(self):
        ok = {"success": True, "message": "Heartbeat received",
              "addons": [{"code": "night_city", "name": "Night City", "lifetime": True}]}
        code, beats, signed_in, c = self.run_beats(lambda h, n: h._reply(ok if n % 3 == 0 else UNKNOWN), wait=0.8)
        self.assertIsNone(code, "two unknown failures and a success, over and over, is a live session")
        self.assertGreaterEqual(beats, 9)
        self.assertTrue(signed_in)
        self.assertEqual([a.code for a in c.addons], ["night_city"])

    def test_an_encrypted_rate_limited_failure_uses_the_rate_limit_budget(self):
        code, beats, _, _ = self.run_beats(lambda h, n: h._reply(RATE_LIMITED),
                                           max_heartbeat_failures=2, max_rate_limited_beats=4)
        self.assertEqual(code, PwfErrorCodes.NETWORK_LOST)
        self.assertEqual(beats, 4)

    def test_unknown_failures_and_rate_limits_never_reset_each_other(self):
        code, beats, _, _ = self.run_beats(lambda h, n: h._reply(UNKNOWN if n % 2 else RATE_LIMITED),
                                           max_heartbeat_failures=3, max_rate_limited_beats=10)
        self.assertEqual(code, PwfErrorCodes.NETWORK_LOST)
        self.assertEqual(beats, 5)

    def test_a_session_ending_code_still_ends_it_on_the_first_beat(self):
        code, beats, _, _ = self.run_beats(lambda h, n: h._reply(
            {"success": False, "error_code": "BANNED", "message": "Your license key has been banned"}))
        self.assertEqual(code, "BANNED")
        self.assertEqual(beats, 1)

    def test_a_heartbeat_reply_that_is_too_large_is_a_beat_without_an_answer(self):
        code, beats, _, _ = self.run_beats(lambda h, n: h._reply(None, raw="a" * (4 * MB + 1)))
        self.assertEqual(code, PwfErrorCodes.NETWORK_LOST)
        self.assertEqual(beats, 3)

    def test_clock_refusals_then_an_encrypted_failure_end_with_network_lost(self):
        def beat(h, n):
            if n < 3:
                h._reply({"success": False, "error_code": "CRYPTO_ERROR", "reason": "CLOCK_SKEW",
                          "server_time": int(time.time()), "message": "Request expired"}, status=401, envelope=False)
            else:
                h._reply(UNKNOWN)
        code, beats, _, _ = self.run_beats(beat, auto_correct_clock=False)
        self.assertEqual(code, PwfErrorCodes.NETWORK_LOST)
        self.assertEqual(beats, 3)


if __name__ == "__main__":
    unittest.main()
