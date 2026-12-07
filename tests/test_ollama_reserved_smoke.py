"""Portable state-machine controls; native inference is tested on the physical host."""
import sys
import tempfile
from pathlib import Path
from contextlib import contextmanager
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_ollama_reserved_smoke as m


class Lease:
    def __init__(self, root, guard):
        self.root = root
        self.marker = root / m.MARKER
        self.uncertain = False

    def __enter__(self):
        with self.marker.open("xb") as out:
            out.write(b"test")
        return self

    def __exit__(self, *_):
        if not self.uncertain:
            self.marker.unlink()


class Private:
    def check(self, path):
        pass


@contextmanager
def guard(root):
    yield lambda fd: None


def create(path, private):
    path.mkdir()


class Tests(TestCase):
    def test_success_releases_live_and_blocks_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claim = root / m.CLAIM_NAME
            result, calls = {}, []
            def smoke(model, evidence):
                self.assertTrue((root / m.MARKER).is_file())
                self.assertTrue((claim / m.MARKER).is_file())
                calls.append(1)
                return {"exact_response": True, "local_loaded_digest_verified": True, "tokens_generated": 2}
            model = {"digest": "a"*64}
            m.infer_once(root, claim, guard, Private(), model, result, reserve=Lease, create=create, smoke=smoke)
            self.assertTrue(result["inference_completed"] and result["live_reservation_released"])
            self.assertFalse((root / m.MARKER).exists())
            self.assertTrue((claim / m.MARKER).exists())
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_already_consumed"):
                m.infer_once(root, claim, guard, Private(), model, {}, reserve=Lease, create=create, smoke=smoke)
            self.assertEqual(calls, [1])

    def test_uncertain_inference_retains_both_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claim = root / m.CLAIM_NAME
            def smoke(*args):
                raise m.pilot.PilotBlocked("ollama_generate_timeout")
            with self.assertRaises(m.pilot.PilotBlocked):
                m.infer_once(root, claim, guard, Private(), {"digest":"a"*64}, {},
                             reserve=Lease, create=create, smoke=smoke)
            self.assertTrue((root / m.MARKER).exists() and (claim / m.MARKER).exists())

    def test_existing_live_lease_blocks_claim_and_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / m.MARKER).write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                m.infer_once(root, root/m.CLAIM_NAME, guard, Private(), {}, {},
                             reserve=Lease, create=create, smoke=lambda *_: self.fail("duplicate"))
            self.assertFalse((root / m.CLAIM_NAME).exists())

    def test_other_model_blocks_generation_admission(self):
        with patch.object(m.pilot, "installed_model", return_value={"digest":"a"*64}), \
             patch.object(m.pilot, "running_observation", return_value={"state":"exact","other_count":1}):
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_scheduler_not_exclusive"):
                m.exact_model()

    def test_incomplete_result_never_releases_live_lease(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_result_unverified"):
                m.infer_once(root, root/m.CLAIM_NAME, guard, Private(), {}, {},
                             reserve=Lease, create=create, smoke=lambda *_: {"exact_response":True})
            self.assertTrue((root / m.MARKER).exists())
