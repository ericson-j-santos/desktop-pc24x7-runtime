"""Portable protocol controls; native security still requires PC24x7."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import provision_ollama_private_root as p


class Private:
    def check(self, path):
        pass


class Tests(unittest.TestCase):
    @contextmanager
    def guard(self, root):
        yield lambda fd: None

    @contextmanager
    def parent_guard(self, root):
        yield None

    def test_create_then_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / p.ROOT_NAME
            calls = []
            def create(path, _):
                calls.append(path)
                path.mkdir()
            a = p.ensure_private(root, Private(), self.guard, create)
            b = p.ensure_private(root, Private(), self.guard, create)
            self.assertEqual(calls, [root])
            self.assertEqual((a[0], b[0], a[1] == b[1]), (True, False, True))

    def test_existing_rejected_root_never_repaired(self):
        @contextmanager
        def deny(path):
            raise p.WindowsStateError("denied")
            yield
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(p.WindowsStateError, "denied"):
                p.ensure_private(Path(tmp), Private(), deny, lambda *a: self.fail("must not create"))

    def test_legacy_marker_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            shared = Path(tmp) / "CommandGateway"
            shared.mkdir()
            marker = shared / p.MARKER
            marker.write_bytes(b"existing")
            with self.assertRaisesRegex(p.WindowsStateError, "existing_reservation"):
                p.validate_scope(Path(tmp) / p.ROOT_NAME, shared, "")
            self.assertEqual(marker.read_bytes(), b"existing")

    def test_configured_root_conflict_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            with self.assertRaisesRegex(p.WindowsStateError, "existing_live_root_conflict"):
                p.validate_scope(parent / p.ROOT_NAME, parent / "CommandGateway", str(parent / "elsewhere"))

    def test_parent_denied_before_any_creation(self):
        @contextmanager
        def deny(path):
            raise p.WindowsStateError("denied")
            yield
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(p.WindowsStateError, "denied"):
                p.execute(root, "123", "provision", Private(), deny, root, {},
                          create=lambda *a: self.fail("must not create"), parent_guard=deny)
            self.assertEqual(list(root.iterdir()), [])

    def test_full_protocol_and_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            shared = parent / "CommandGateway"
            shared.mkdir()
            calls = []
            def create(path, _):
                calls.append(path)
                path.mkdir()
            def qualification(path, source):
                (path / p.MARKER).write_bytes(b"reservation-v1:" + b"a"*32 + b"\n")
                return {key: True for key in ("ok", "native_windows", "private_root_verified",
                    "exclusive_create_verified", "release_verified", "process_crash_marker_retained",
                    "crash_replay_blocked")}
            with patch.dict(os.environ, {"REQSYS_OLLAMA_ADMISSION_STATE_DIR": ""}), \
                 patch.object(p, "security_text", return_value="fixture"):
                first = {}
                p.execute(parent, "123", "provision", Private(), self.guard, parent, first, create, qualification, parent_guard=self.parent_guard)
                second = {}
                p.execute(parent, "123", "readback", Private(), self.guard, parent, second, create,
                          lambda *a: self.fail("qualification replay not allowed"), parent_guard=self.parent_guard)
            self.assertEqual(len(calls), 2)
            self.assertTrue(first["root_replay_verified"] and first["shared_acl_unchanged"] and second["ok"])
            self.assertTrue(second["fixture_marker_readback"])
            self.assertTrue(first["creation_parent_verified"] and second["creation_parent_verified"])
            self.assertTrue(first["root_creation_api_succeeded"] and first["fixture_creation_api_succeeded"])
            self.assertEqual(list(shared.iterdir()), [])

    def test_readback_missing_root_never_creates(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            (parent / "CommandGateway").mkdir()
            with patch.dict(os.environ, {"REQSYS_OLLAMA_ADMISSION_STATE_DIR": ""}), \
                 patch.object(p, "security_text", return_value="fixture"), \
                 self.assertRaisesRegex(p.WindowsStateError, "root_missing"):
                p.execute(parent, "123", "readback", Private(), self.guard, parent, {},
                          create=lambda *a: self.fail("readback must not create"), parent_guard=self.parent_guard)

    def test_existing_root_required_never_recreates(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            (parent / "CommandGateway").mkdir()
            with patch.dict(os.environ, {"REQSYS_OLLAMA_ADMISSION_STATE_DIR": ""}), \
                 patch.object(p, "security_text", return_value="fixture"), \
                 self.assertRaisesRegex(p.WindowsStateError, "prior_private_root_missing"):
                p.execute(parent, "123", "provision", Private(), self.guard, parent,
                          {"require_existing_root": True},
                          create=lambda *a: self.fail("must not recreate root"), parent_guard=self.parent_guard)

    def test_unknown_reason_not_leaked(self):
        self.assertEqual(p.safe_reason(p.WindowsStateError("private arbitrary detail")), "provision_unclassified")


if __name__ == "__main__":
    unittest.main()
