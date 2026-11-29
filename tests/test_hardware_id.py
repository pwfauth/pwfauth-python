"""1.8.0: the hardware id has no stand-in any more, and the id 1.7.0 and older sent from this PC goes along as
hwid_prev at sign-in. Same loopback server as test_client.py for the requests"""
import os
import platform
import socket
import subprocess
import sys
import unittest
from unittest.mock import mock_open, patch

import pwfauth.hardware_id as hw
from pwfauth import (PwfError, PwfHardwareIdError, get_hardware_id, get_previous_hardware_id,
                     reset_hardware_id_cache)

from test_v110 import Base, _body, _plain

WINDOWS = platform.system() == "Windows"
KEY = r"HKLM\SOFTWARE\Microsoft\Cryptography"


def _reg(exe, *extra):
    out = subprocess.run([exe, "query", KEY, "/v", "MachineGuid", *extra], capture_output=True).stdout
    out = out.decode("utf-8", errors="replace")
    return out.split("REG_SZ", 1)[1].strip() if "REG_SZ" in out else ""


def _system_reg(folder):
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), folder, "reg.exe")


class HwCase(unittest.TestCase):
    def setUp(self):
        reset_hardware_id_cache()
        self.addCleanup(reset_hardware_id_cache)
        self.addCleanup(patch.stopall)

    def as_system(self, name):
        patch.object(hw.platform, "system", return_value=name).start()


class TestHardwareId(HwCase):
    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_windows_sends_the_machine_guid_of_the_64_bit_view(self):
        self.assertEqual(get_hardware_id(), _reg(_system_reg("System32"), "/reg:64"))

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_windows_reads_the_registry_without_reg_exe(self):
        run = patch.object(hw.subprocess, "run").start()
        self.assertTrue(get_hardware_id())
        run.assert_not_called()

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_windows_without_a_machine_guid_raises_instead_of_sending_a_stand_in(self):
        patch.object(hw, "_windows_machine_guid", side_effect=FileNotFoundError(2, "missing")).start()
        patch.object(hw.socket, "gethostname", return_value="DESKTOP-OLD").start()
        with self.assertRaises(PwfHardwareIdError) as cm:
            get_hardware_id()
        self.assertIsInstance(cm.exception, PwfError)
        self.assertIn("MachineGuid", str(cm.exception))
        self.assertFalse(str(cm.exception).endswith("."))

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_windows_with_an_empty_machine_guid_raises(self):
        patch.object(hw, "_windows_machine_guid", return_value="   ").start()
        with self.assertRaises(PwfHardwareIdError):
            get_hardware_id()

    def test_linux_reads_etc_machine_id(self):
        self.as_system("Linux")
        patch.object(hw.os.path, "exists", side_effect=lambda p: p == "/etc/machine-id").start()
        patch("builtins.open", mock_open(read_data="0f3c9a1b2d4e\n")).start()
        self.assertEqual(get_hardware_id(), "0f3c9a1b2d4e")

    def test_linux_without_a_machine_id_sends_the_host_name(self):
        self.as_system("Linux")
        patch.object(hw.os.path, "exists", return_value=False).start()
        patch.object(hw.socket, "gethostname", return_value=" build-runner-7 ").start()
        self.assertEqual(get_hardware_id(), "build-runner-7")

    def test_linux_without_a_machine_id_or_host_name_raises(self):
        self.as_system("Linux")
        patch.object(hw.os.path, "exists", return_value=False).start()
        patch.object(hw.socket, "gethostname", side_effect=OSError("no name")).start()
        with self.assertRaises(PwfHardwareIdError) as cm:
            get_hardware_id()
        self.assertIn("/etc/machine-id", str(cm.exception))

    def test_mac_runs_ioreg_by_its_full_path(self):
        self.as_system("Darwin")
        seen = []
        out = b'  "IOPlatformUUID" = "5C1A7E2B-0000-4F00-9D3C-2E5B6A7C8D9E"\n'
        patch.object(hw.subprocess, "run", side_effect=lambda args, **kw: seen.append(args) or
                     subprocess.CompletedProcess(args, 0, out, b"")).start()
        self.assertEqual(get_hardware_id(), "5C1A7E2B-0000-4F00-9D3C-2E5B6A7C8D9E")
        self.assertEqual(seen[0][0], "/usr/sbin/ioreg")

    def test_the_id_is_read_once(self):
        first = patch.object(hw, "_resolve", return_value="id-1").start()
        self.assertEqual(get_hardware_id(), "id-1")
        self.assertEqual(get_hardware_id(), "id-1")
        self.assertEqual(first.call_count, 1)


class TestPreviousHardwareId(HwCase):
    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_nothing_to_move_where_the_old_read_found_the_same_guid(self):
        if sys.maxsize <= 2 ** 32 and os.environ.get("PROCESSOR_ARCHITEW6432"):
            self.skipTest("a 32-bit Python on 64-bit Windows")
        self.assertEqual(hw._legacy_windows_id(), get_hardware_id())
        self.assertIsNone(get_previous_hardware_id())

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_a_32_bit_python_on_64_bit_windows_sent_the_host_name(self):
        wow = _system_reg("SysWOW64")
        if not os.path.exists(wow):
            self.skipTest("32-bit Windows")
        if _reg(wow):
            self.skipTest("this PC has a MachineGuid in the 32-bit view too")
        # reg.exe in a 32-bit process is the SysWOW64 one: 1.7.0 found no MachineGuid there and sent the host name
        patch.object(hw, "_run", side_effect=lambda args: hw.subprocess.run(
            [wow] + args[1:], capture_output=True).stdout.decode("utf-8", errors="replace")).start()
        self.assertEqual(get_previous_hardware_id(), socket.gethostname().strip())

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_the_old_read_runs_reg_exe_from_the_system_folder(self):
        seen = []
        patch.object(hw, "_run", side_effect=lambda args: seen.append(args) or "").start()
        patch.object(hw.socket, "gethostname", return_value="DESKTOP-OLD").start()
        self.assertEqual(get_previous_hardware_id(), "DESKTOP-OLD")
        self.assertTrue(os.path.isabs(seen[0][0]), seen[0][0])
        self.assertEqual(os.path.normcase(os.path.dirname(seen[0][0])), os.path.normcase(os.path.dirname(_system_reg("System32"))))

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_unknown_host_is_never_sent(self):
        patch.object(hw, "_run", return_value="").start()
        patch.object(hw.socket, "gethostname", side_effect=OSError("no name")).start()
        self.assertIsNone(get_previous_hardware_id())

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_no_previous_id_when_this_pc_has_no_id_now(self):
        patch.object(hw, "_windows_machine_guid", return_value="").start()
        patch.object(hw, "_run", return_value="").start()
        patch.object(hw.socket, "gethostname", return_value="DESKTOP-OLD").start()
        self.assertIsNone(get_previous_hardware_id())

    def test_nothing_to_move_off_windows(self):
        self.as_system("Linux")
        patch.object(hw.os.path, "exists", return_value=False).start()
        patch.object(hw.socket, "gethostname", return_value="runner").start()
        self.assertIsNone(get_previous_hardware_id())


class TestClientSendsTheIds(Base):
    def setUp(self):
        super().setUp()
        self.current = patch("pwfauth.client.get_hardware_id", return_value="NEW-GUID").start()
        self.previous = patch("pwfauth.client.get_previous_hardware_id", return_value="DESKTOP-OLD").start()
        self.bodies = {}

    def record(self, path, reply, plain=False):
        def handler(h, raw):
            self.bodies[path] = _body(raw)
            if plain:
                _plain(h, reply)
            else:
                h._reply(reply)
        self.route(path, handler)

    def test_login_account_login_and_trial_send_the_previous_id(self):
        ok = {"success": True, "session_id": "s", "heartbeat_interval": 30}
        self.record("/api/auth/login.php", ok)
        self.record("/api/auth/account-login.php", ok, plain=True)
        self.record("/api/auth/trial.php", {"success": True, "license_key": "T"}, plain=True)
        c = self.client()
        self.assertTrue(c.login("K").success)
        c._session_id = None
        self.assertTrue(c.account_login("u", "p").success)
        c._session_id = None
        self.assertTrue(c.create_trial().success)
        for path in ("/api/auth/login.php", "/api/auth/account-login.php", "/api/auth/trial.php"):
            self.assertEqual(self.bodies[path].get("hwid"), "NEW-GUID", path)
            self.assertEqual(self.bodies[path].get("hwid_prev"), "DESKTOP-OLD", path)

    def test_heartbeat_and_check_key_send_only_the_id(self):
        self.record("/api/auth/check-key.php", {"success": True})
        self.record("/api/auth/heartbeat.php", {"success": True})
        c = self.signed_in()
        c.check_key("K")
        c.heartbeat()
        for path in ("/api/auth/check-key.php", "/api/auth/heartbeat.php"):
            self.assertEqual(self.bodies[path].get("hwid"), "NEW-GUID", path)
            self.assertNotIn("hwid_prev", self.bodies[path], path)

    def test_an_id_of_your_own_sends_no_previous_id(self):
        self.record("/api/auth/login.php", {"success": True, "session_id": "s", "heartbeat_interval": 30})
        c = self.client(hardware_id="my-own-id")
        self.assertTrue(c.login("K").success)
        self.assertEqual(self.bodies["/api/auth/login.php"], {"license_key": "K", "hwid": "my-own-id"})
        self.previous.assert_not_called()
        self.current.assert_not_called()

    def test_the_same_id_as_before_sends_no_previous_id(self):
        self.previous.return_value = None
        self.record("/api/auth/login.php", {"success": True, "session_id": "s", "heartbeat_interval": 30})
        self.assertTrue(self.client().login("K").success)
        self.assertNotIn("hwid_prev", self.bodies["/api/auth/login.php"])

    def test_a_pc_without_an_id_fails_at_sign_in_not_in_the_constructor(self):
        self.current.side_effect = PwfHardwareIdError("no id")
        self.record("/api/auth/login.php", {"success": True, "session_id": "s", "heartbeat_interval": 30})
        c = self.client()
        with self.assertRaises(PwfHardwareIdError):
            c.login("K")
        with self.assertRaises(PwfError):
            c.create_trial()
        self.assertEqual(self.bodies, {})
        self.assertFalse(c.is_signed_in)

    def test_hardware_id_can_still_be_set(self):
        c = self.client()
        c.hardware_id = "set-later"
        self.assertEqual(c.hardware_id, "set-later")
        self.record("/api/auth/login.php", {"success": True, "session_id": "s", "heartbeat_interval": 30})
        c.login("K")
        self.assertNotIn("hwid_prev", self.bodies["/api/auth/login.php"])


if __name__ == "__main__":
    unittest.main()
