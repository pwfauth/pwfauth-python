"""1.7.0: the Support ID of the signed-in key or account (user.support_id in the sign-in reply).
Same loopback server as test_client.py: every request is really encrypted, sent, answered and decrypted."""
import unittest

from test_v110 import Base, _plain


class TestSupportId(Base):
    def test_key_sign_in_takes_the_support_id(self):
        self.route("/api/auth/login.php", lambda h, raw: h._reply(
            {"success": True, "session_id": "s", "heartbeat_interval": 30, "user": {"license_key": "K", "support_id": "48271935"}}))
        c = self.client()
        self.assertIsNone(c.support_id)
        res = c.login("K")
        self.assertTrue(res.success)
        self.assertEqual(c.support_id, "48271935")
        self.assertEqual(res.license.support_id, "48271935")

    def test_account_sign_in_takes_the_accounts_support_id(self):
        self.route("/api/auth/account-login.php", lambda h, raw: _plain(h, {
            "success": True, "session_id": "acc-1", "heartbeat_interval": 30, "user": {"username": "bob", "support_id": "61837204"}}))
        c = self.client()
        self.assertTrue(c.account_login("bob", "pw").success)
        self.assertEqual(c.support_id, "61837204")

    def test_an_older_server_without_it_leaves_it_none(self):
        c = self.signed_in()
        self.assertTrue(c.is_signed_in)
        self.assertIsNone(c.support_id)

    def test_signing_out_forgets_it(self):
        self.route("/api/auth/login.php", lambda h, raw: h._reply(
            {"success": True, "session_id": "s", "heartbeat_interval": 30, "user": {"support_id": "48271935"}}))
        self.route("/api/auth/logout.php", lambda h, raw: h._reply({"success": True}))
        c = self.client()
        c.login("K")
        self.assertEqual(c.support_id, "48271935")
        c.logout()
        self.assertIsNone(c.support_id)

    def test_a_refused_sign_in_does_not_set_it(self):
        self.route("/api/auth/login.php", lambda h, raw: h._reply(
            {"success": False, "error_code": "INVALID_KEY", "message": "Invalid license key", "user": {"support_id": "48271935"}}))
        c = self.client()
        try:
            c.login("K")
        except Exception:
            pass
        self.assertIsNone(c.support_id)


if __name__ == "__main__":
    unittest.main()
