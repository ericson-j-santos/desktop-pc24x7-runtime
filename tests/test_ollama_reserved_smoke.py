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


def recheck(model, result):
    result["scheduler_rechecked_under_lease"] = True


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
                return {"exact_response": True, "local_loaded_digest_verified": True, "tokens_generated": 2,
                        "running_during": {"other_model_seen": False}, "running_after": {"other_count": 0}}
            model = {"digest": "a"*64}
            m.infer_once(root, claim, guard, Private(), model, result, reserve=Lease, create=create, recheck=recheck, smoke=smoke)
            self.assertTrue(result["inference_completed"] and result["live_reservation_released"])
            self.assertFalse((root / m.MARKER).exists())
            self.assertTrue((claim / m.MARKER).exists())
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_already_consumed"):
                m.infer_once(root, claim, guard, Private(), model, {}, reserve=Lease, create=create, recheck=recheck, smoke=smoke)
            self.assertEqual(calls, [1])

    def test_uncertain_inference_retains_both_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claim = root / m.CLAIM_NAME
            def smoke(*args):
                raise m.pilot.PilotBlocked("ollama_generate_timeout")
            with self.assertRaises(m.pilot.PilotBlocked):
                m.infer_once(root, claim, guard, Private(), {"digest":"a"*64}, {},
                             reserve=Lease, create=create, recheck=recheck, smoke=smoke)
            self.assertTrue((root / m.MARKER).exists() and (claim / m.MARKER).exists())

    def test_existing_live_lease_blocks_claim_and_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / m.MARKER).write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                m.infer_once(root, root/m.CLAIM_NAME, guard, Private(), {}, {},
                             reserve=Lease, create=create, recheck=recheck, smoke=lambda *_: self.fail("duplicate"))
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
                             reserve=Lease, create=create, recheck=recheck, smoke=lambda *_: {"exact_response":True})
            self.assertTrue((root / m.MARKER).exists())

    def test_natural_expiry_only_then_admit(self):
        result, pauses = {}, []
        samples = [{"state":"absent","other_count":1}, {"state":"exact","other_count":0}]
        with patch.object(m.pilot, "installed_model", return_value={"digest":"a"*64}), \
             patch.object(m.pilot, "running_observation", side_effect=samples), \
             patch.object(m, "resident_expiry", return_value={"classification":"within_budget","wait_seconds":7}):
            self.assertEqual(m.exact_model(result, wait=True, pause=pauses.append)["digest"], "a"*64)
        self.assertEqual(pauses, [7])
        self.assertEqual(result["scheduler_observations"], samples)

    def test_digest_mismatch_never_retries(self):
        result = {}
        with patch.object(m.pilot, "installed_model", return_value={"digest":"a"*64}), \
             patch.object(m.pilot, "running_observation", return_value={"state":"digest_mismatch","other_count":0}) as call:
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_scheduler_not_exclusive"):
                m.exact_model(result, wait=True, pause=lambda *_: self.fail("identity mismatch is not transient"))
        self.assertEqual(call.call_count, 1)
        self.assertEqual(result["scheduler_observations"][0]["state"], "digest_mismatch")

    def test_scheduler_recheck_failure_does_not_consume_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def deny(*args):
                raise m.WindowsStateError("smoke_scheduler_not_exclusive")
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_scheduler_not_exclusive"):
                m.infer_once(root, root/m.CLAIM_NAME, guard, Private(), {}, {},
                             reserve=Lease, create=create, recheck=deny,
                             smoke=lambda *_: self.fail("must not generate"))
            self.assertFalse((root/m.MARKER).exists())
            self.assertFalse((root/m.CLAIM_NAME).exists())

    def test_expiry_metadata_is_sanitized_and_bounded(self):
        from datetime import datetime, timezone, timedelta
        now = datetime(2026, 12, 7, tzinfo=timezone.utc)
        model = {"digest":"a"*64}
        for offset, classification, wait_seconds in [(5,"within_budget",7),(287,"within_budget",289),(289,"outside_budget",None),(86401,"outside_budget",None)]:
            item = {"name":"unrelated-private-model","digest":"b"*64,
                    "expires_at":(now+timedelta(seconds=offset)).isoformat()}
            with patch.object(m.pilot, "http_json", return_value={"models":[item]}):
                result = m.resident_expiry(model, 1, now=now)
            self.assertEqual(result["classification"], classification)
            self.assertEqual(result["wait_seconds"], wait_seconds)
            self.assertNotIn(item["name"], str(result))
            self.assertNotIn(item["digest"], str(result))

    def test_expiry_outside_budget_is_not_polled_or_forced(self):
        evidence = {}
        with patch.object(m.pilot, "installed_model", return_value={"digest":"a"*64}), \
             patch.object(m.pilot, "running_observation", return_value={"state":"absent","other_count":1}) as call, \
             patch.object(m, "resident_expiry", return_value={"classification":"outside_budget","wait_seconds":None}):
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_scheduler_not_exclusive"):
                m.exact_model(evidence, wait=True, pause=lambda *_: self.fail("outside budget"))
        self.assertEqual(call.call_count, 1)
        self.assertEqual(evidence["resident_expiry"]["classification"], "outside_budget")

    def test_expired_metadata_does_not_override_actual_residency(self):
        evidence, waits = {}, []
        with patch.object(m.pilot, "installed_model", return_value={"digest":"a"*64}), \
             patch.object(m.pilot, "running_observation", return_value={"state":"absent","other_count":1}) as call, \
             patch.object(m, "resident_expiry", return_value={"classification":"within_budget","wait_seconds":2}):
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_scheduler_not_exclusive"):
                m.exact_model(evidence, wait=True, pause=waits.append)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(waits, [2])
        self.assertFalse(evidence["natural_expiry_observed"])

    def test_expiry_wait_fits_observed_287_seconds(self):
        evidence, waits = {}, []
        elapsed = [0]
        def pause(seconds):
            waits.append(seconds)
            elapsed[0] += seconds
        with patch.object(m.pilot, "installed_model", return_value={"digest":"a"*64}), \
             patch.object(m.pilot, "running_observation", side_effect=[{"state":"absent","other_count":1},{"state":"absent","other_count":0}]), \
             patch.object(m, "resident_expiry", return_value={"classification":"within_budget","wait_seconds":289}):
            m.exact_model(evidence, wait=True, pause=pause, monotonic=lambda:elapsed[0])
        self.assertEqual(waits, [289])
        self.assertTrue(evidence["natural_expiry_observed"])

    def test_slow_preflight_never_overruns_watchdog_budget(self):
        with patch.object(m.pilot, "installed_model", return_value={"digest":"a"*64}), \
             patch.object(m.pilot, "running_observation", return_value={"state":"absent","other_count":1}), \
             patch.object(m, "resident_expiry", return_value={"classification":"within_budget","wait_seconds":289}):
            ticks = iter([0, 10])
            with self.assertRaisesRegex(m.WindowsStateError, "smoke_expiry_deadline_exceeded"):
                m.exact_model({}, wait=True, pause=lambda *_:self.fail("deadline"), monotonic=lambda:next(ticks))
