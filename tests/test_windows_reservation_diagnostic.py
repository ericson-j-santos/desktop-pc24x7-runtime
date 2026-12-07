import hashlib
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from reqsys_ollama_gateway import windows_reservation as m

SOURCE = ROOT / 'scripts' / 'desktop_gitlab_capacity_claim.py'

class DiagnosticTests(unittest.TestCase):
    def get_guard(self, *, enter=None, file=None, leave=None):
        code = f'''from contextlib import contextmanager
class ClaimError(ValueError): pass
@contextmanager
def windows_private_root(root):
    if {enter is not None!r}: raise ClaimError(*{enter!r})
    def verify(fd):
        if {file is not None!r}: raise ClaimError(*{file!r})
    yield verify
    if {leave is not None!r}: raise ClaimError(*{leave!r})
'''.encode()
        with patch.object(m.subprocess, 'check_output', return_value=code), patch.object(m, 'GUARD_SHA256', hashlib.sha256(code).hexdigest()):
            return m.verified_guard(SOURCE)

    def test_known_codes_are_preserved_and_fail_closed(self):
        for code in m._GUARD_REASON_CODES:
            with self.subTest(code=code):
                for phase in ('enter', 'file', 'leave'):
                    guard = self.get_guard(**{phase: (code,)})
                    expected = 'file' if phase == 'file' else 'root_or_ancestor'
                    with self.assertRaises(m.WindowsStateError) as caught:
                        with guard(SOURCE) as verify:
                            verify(7)
                    self.assertEqual(str(caught.exception), f'windows_state_security_unverified:{expected}:{code}')
                    self.assertTrue(caught.exception.__suppress_context__)

    def test_arbitrary_payload_does_not_escape(self):
        for payload in [('secret=private/path',), ('AUDIT_OWNER_REJECTED', 'private'), (), (123,), (['private'],)]:
            with self.subTest(payload=payload):
                for phase in ('enter', 'file', 'leave'):
                    guard = self.get_guard(**{phase: payload})
                    expected = 'file' if phase == 'file' else 'root_or_ancestor'
                    with self.assertRaises(m.WindowsStateError) as caught:
                        with guard(SOURCE) as verify:
                            verify(7)
                    self.assertEqual(str(caught.exception), f'windows_state_security_unverified:{expected}:UNCLASSIFIED')

    def test_positive_unchanged(self):
        with self.get_guard()(SOURCE) as verify:
            self.assertIsNone(verify(7))

    def test_wrong_hash_still_rejected(self):
        with patch.object(m.subprocess, 'check_output', return_value=b'raise AssertionError("must never execute")'):
            with self.assertRaisesRegex(m.WindowsStateError, '^windows_guard_source_mismatch$'):
                m.verified_guard(SOURCE)

    def test_missing_git_object_still_rejected(self):
        with patch.object(m.subprocess, 'check_output', side_effect=OSError):
            with self.assertRaisesRegex(m.WindowsStateError, '^windows_guard_source_invalid$'):
                m.verified_guard(SOURCE)


class ReservationCreationTests(unittest.TestCase):
    def test_non_windows_or_arbitrary_target_rejected(self):
        for name in ("other", m.MARKER):
            with patch.object(m.os, "name", "posix"):
                with self.assertRaisesRegex(m.WindowsStateError, "creation_scope_rejected"):
                    m._create_reservation_fd(ROOT / name)

    def test_failed_security_keeps_new_marker_and_never_overwrites(self):
        import tempfile
        import os
        from contextlib import contextmanager
        @contextmanager
        def guard(root):
            def deny(fd):
                raise m.WindowsStateError("windows_state_security_unverified:file:AUDIT_OWNER_REJECTED")
            yield deny
        def create(path):
            return os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(m, "_create_reservation_fd", side_effect=create) as creator:
                with self.assertRaisesRegex(m.WindowsStateError, "AUDIT_OWNER_REJECTED"):
                    with m.WindowsReservation(root, guard):
                        self.fail("unverified marker must never enter")
                self.assertTrue((root / m.MARKER).exists())
                with self.assertRaisesRegex(m.WindowsStateError, "reserved_or_uncertain"):
                    with m.WindowsReservation(root, guard):
                        self.fail("existing marker must never enter")
                self.assertEqual(creator.call_count, 2)
                self.assertEqual((root / m.MARKER).read_bytes(), b"")

    def test_portable_exclusive_and_release_using_injected_creator(self):
        import tempfile
        import os
        from contextlib import contextmanager
        @contextmanager
        def guard(root):
            yield lambda fd: None
        def create(path):
            return os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(m, "_create_reservation_fd", side_effect=create):
                with m.WindowsReservation(root, guard):
                    with self.assertRaisesRegex(m.WindowsStateError, "reserved_or_uncertain"):
                        with m.WindowsReservation(root, guard):
                            self.fail("duplicate")
                self.assertFalse((root / m.MARKER).exists())
                with m.WindowsReservation(root, guard) as lease:
                    lease.uncertain = True
                self.assertTrue((root / m.MARKER).is_file())

if __name__ == '__main__':
    unittest.main()
