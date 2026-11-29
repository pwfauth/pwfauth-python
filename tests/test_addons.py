"""1.6.0: add-ons (redeem_addon, get_addons, addons, has_addon, on_addons_changed) and protected files (get_resource).
Same loopback server as test_client.py: every request is really encrypted, sent, answered and decrypted."""
import base64
import hashlib
import json
import threading
import unittest
from datetime import datetime, timezone

from pwfauth import Addon, CryptoEnvelope, PwfError, PwfErrorCodes, PwfRefusedError, PwfSecurityError
from test_client import SECRET
from test_v110 import Base

NIGHT = {"code": "night_city", "name": "Night City map pack", "lifetime": True, "expires_at": None, "days_remaining": None}
PRO = {"code": "pro_mode", "name": "Pro mode", "lifetime": False, "expires_at": "2026-11-27T10:00:00Z", "days_remaining": 30}


def _body(raw):
    return json.loads(CryptoEnvelope(SECRET).decrypt(raw)) if raw else {}


class _Case(Base):
    def capture(self, path, reply=None):
        seen = {}

        def handler(h, raw):
            seen["body"] = _body(raw)
            h._reply(reply or {"success": True})

        self.route(path, handler)
        return seen


class TestAddons(_Case):
    def signed_in_with(self, addons, **kw):
        self.route("/api/auth/login.php", lambda h, raw: h._reply(
            {"success": True, "session_id": "s", "heartbeat_interval": 30, "addons": addons}))
        c = self.client(**kw)
        self.assertTrue(c.login("K").success)
        return c

    def test_sign_in_takes_the_addons_and_has_addon_checks_by_code(self):
        c = self.signed_in_with([NIGHT, PRO])
        self.assertEqual([a.code for a in c.addons], ["night_city", "pro_mode"])
        self.assertTrue(c.has_addon("night_city"))
        self.assertFalse(c.has_addon("Night_City"))
        self.assertFalse(c.has_addon("neon_skins"))
        self.assertTrue(c.addons[0].lifetime)
        self.assertIsNone(c.addons[0].expires_at)
        self.assertFalse(c.addons[1].lifetime)
        self.assertEqual(c.addons[1].expires_at, datetime(2026, 11, 27, 10, 0, tzinfo=timezone.utc))
        self.assertEqual(c.addons[1].days_remaining, 30)

    def test_an_older_server_without_addons_leaves_the_list_empty(self):
        self.assertEqual(self.signed_in().addons, ())

    def test_redeem_addon_sends_session_and_key_and_updates_the_list(self):
        seen = self.capture("/api/auth/redeem-addon.php", {"success": True, "message": "Night City map pack is yours", "addon": NIGHT, "addons": [NIGHT]})
        c = self.signed_in()
        added = c.redeem_addon("  ncabc-12345 ")
        self.assertEqual(seen["body"], {"session_id": "s", "addon_key": "ncabc-12345"})
        self.assertIsInstance(added, Addon)
        self.assertEqual(added.code, "night_city")
        self.assertTrue(c.has_addon("night_city"))

    def test_a_refusal_raises_with_the_code_and_keeps_the_list(self):
        self.capture("/api/auth/redeem-addon.php", {"success": False, "error_code": "ADDON_KEY_USED", "message": "This add-on key has already been used"})
        c = self.signed_in_with([PRO])
        with self.assertRaises(PwfRefusedError) as cm:
            c.redeem_addon("USED")
        self.assertEqual(cm.exception.error_code, PwfErrorCodes.ADDON_KEY_USED)
        self.assertIn("already been used", str(cm.exception))
        self.assertEqual([a.code for a in c.addons], ["pro_mode"])

    def test_addon_calls_need_a_session_and_a_key(self):
        c = self.client()
        with self.assertRaises(PwfError):
            c.redeem_addon("ANY")
        with self.assertRaises(PwfError):
            c.get_addons()
        with self.assertRaises(ValueError):
            self.signed_in().redeem_addon("   ")

    def test_get_addons_replaces_the_list(self):
        seen = self.capture("/api/auth/addons.php", {"success": True, "addons": [PRO]})
        c = self.signed_in_with([NIGHT])
        self.assertEqual([a.code for a in c.get_addons()], ["pro_mode"])
        self.assertEqual(seen["body"], {"session_id": "s"})
        self.assertFalse(c.has_addon("night_city"))

    def test_logout_forgets_them(self):
        self.route("/api/auth/logout.php", lambda h, raw: h._reply({"success": True}))
        c = self.signed_in_with([NIGHT])
        c.logout()
        self.assertEqual(c.addons, ())

    def test_heartbeats_update_the_list_and_call_back_only_on_a_change(self):
        lists = [[], [NIGHT], [NIGHT], []]
        served = {"n": 0}
        done = threading.Event()

        def beat(h, raw):
            i = served["n"]
            served["n"] += 1
            if i >= len(lists):
                done.set()
            h._reply({"success": True, "message": "Heartbeat received", "addons": lists[min(i, len(lists) - 1)]})

        self.route("/api/auth/heartbeat.php", beat)
        c = self.signed_in_with([], heartbeat_seconds=0.05)
        seen = []
        c.on_addons_changed = lambda addons: seen.append(",".join(a.code for a in addons))
        c.start_heartbeat()
        self.assertTrue(done.wait(5))
        c.stop_heartbeat()
        self.assertEqual(seen, ["night_city", ""])
        self.assertTrue(c.is_signed_in)


class TestResource(_Case):
    def test_get_resource_checks_the_sha256(self):
        data = b"NIGHT-CITY-DATA"
        seen = self.capture("/api/auth/resource.php", {"success": True, "name": "maps.pak", "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(), "data": base64.b64encode(data).decode()})
        c = self.signed_in()
        self.assertEqual(c.get_resource("maps.pak"), data)
        self.assertEqual(seen["body"], {"session_id": "s", "name": "maps.pak"})

    def test_a_changed_file_is_refused(self):
        self.capture("/api/auth/resource.php", {"success": True, "name": "maps.pak", "sha256": "0" * 64,
                                                 "data": base64.b64encode(b"changed").decode()})
        with self.assertRaises(PwfSecurityError):
            self.signed_in().get_resource("maps.pak")

    def test_a_locked_file_is_not_found(self):
        self.capture("/api/auth/resource.php", {"success": False, "error_code": "NOT_FOUND", "message": "No such file."})
        with self.assertRaises(PwfRefusedError) as cm:
            self.signed_in().get_resource("maps.pak")
        self.assertEqual(cm.exception.error_code, "NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
