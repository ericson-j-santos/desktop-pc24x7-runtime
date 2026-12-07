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

if __name__ == '__main__':
    unittest.main()
