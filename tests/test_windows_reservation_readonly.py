import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import qualify_windows_reservation_readonly as p

class ReadOnlyTests(unittest.TestCase):
    @contextmanager
    def guard(self, root):
        yield lambda fd: None

    def test_absent_fixture_not_created(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            result = p.observe(root, self.guard)
            self.assertEqual(result['reason'], 'prior_fixture_absent')
            self.assertEqual(list(root.iterdir()), [])
            self.assertFalse(result['ok'])

    def test_existing_marker_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            fixture = root / ('ollama-win-qual-' + p.PRIOR_RUN)
            fixture.mkdir()
            marker = fixture / p.MARKER
            marker.write_bytes(b'fixture')
            before = marker.stat()
            for _ in range(2):
                result = p.observe(root, self.guard)
                self.assertEqual(result['reason'], 'prior_rejection_not_reproduced')
                self.assertFalse(result['ok'])
            self.assertEqual(marker.read_bytes(), b'fixture')
            self.assertEqual((marker.stat().st_ino, marker.stat().st_mtime_ns), (before.st_ino, before.st_mtime_ns))

    def test_parent_rejection_is_classified(self):
        @contextmanager
        def guard(root):
            raise p.WindowsStateError('windows_state_security_unverified:root_or_ancestor:AUDIT_OWNER_REJECTED')
            yield
        result = p.observe(Path('not-inspected'), guard)
        self.assertEqual(result['stage'], 'parent')
        self.assertTrue(result['reason'].endswith(':AUDIT_OWNER_REJECTED'))
        self.assertFalse(result['ok'])

    def test_arbitrary_reason_is_sanitized(self):
        @contextmanager
        def guard(root):
            raise p.WindowsStateError('windows_state_security_unverified:private payload')
            yield
        self.assertEqual(p.observe(Path('not-inspected'), guard)['reason'], 'diagnostic_unclassified')

    def test_non_windows_host_rejected(self):
        with patch.object(p.os, 'name', 'posix'), patch('builtins.print') as output:
            self.assertEqual(p.main(), 2)
            self.assertIn('diagnostic_precondition_rejected', output.call_args.args[0])
