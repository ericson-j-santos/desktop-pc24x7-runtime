"""One governed DEV smoke using the already qualified Windows reservation."""
from __future__ import annotations
import json
from datetime import datetime, timezone
from math import ceil
import os
from pathlib import Path
import re
import sys
import time

import ollama_cpu_pilot as pilot
import register_reqsys_dev_owner_actions as registry
from provision_ollama_private_root import (
    ROOT_NAME, directory_id, present, require, snapshot_shared, validate_scope,
    verify_marker, create_private_directory, ensure_private, safe_reason,
)
from reqsys_ollama_gateway.windows_reservation import (
    MARKER, WindowsReservation, WindowsStateError, verified_guard, verified_creation_parent,
)

QUALIFIED_RUN = "47813417552"
CLAIM_NAME = "ollama-smoke-proof-v1"


MAX_EXPIRY_WAIT_SECONDS = 290
PRE_ADMISSION_LIMIT_SECONDS = 299
EXPIRY_GRACE_SECONDS = 2


def resident_expiry(model, expected_count, *, now=None):
    """Read only resident metadata; never report another model's identity."""
    now = now or datetime.now(timezone.utc)
    try:
        items = pilot.http_json("/api/ps", timeout=3).get("models")
    except pilot.PilotBlocked:
        return {"classification": "metadata_unavailable"}
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        return {"classification": "metadata_invalid"}
    others = [x for x in items if x.get("name") != pilot.MODEL]
    if len(others) != expected_count:
        return {"classification": "resident_set_changed", "other_count": len(others)}
    remaining = []
    for item in others:
        value = item.get("expires_at")
        try:
            expiry = datetime.fromisoformat(value) if isinstance(value, str) and len(value) <= 64 else None
            if expiry is None or expiry.tzinfo is None:
                return {"classification": "expiry_unavailable"}
            remaining.append(max(0, ceil((expiry - now).total_seconds())))
        except (ValueError, OverflowError, TypeError):
            return {"classification": "expiry_unavailable"}
    if not remaining:
        return {"classification": "resident_set_changed", "other_count": 0}
    seconds = max(remaining)
    delay = seconds + EXPIRY_GRACE_SECONDS
    return {"classification": "within_budget" if delay <= MAX_EXPIRY_WAIT_SECONDS else "outside_budget",
            "other_count": len(others), "expiry_seconds": seconds if seconds <= 86400 else None,
            "expiry_over_24h": seconds > 86400,
            "same_digest_as_target": any(x.get("digest") == model["digest"] for x in others),
            "wait_seconds": delay if delay <= MAX_EXPIRY_WAIT_SECONDS else None}


def exact_model(result=None, *, wait=False, pause=time.sleep, monotonic=time.monotonic):
    started = monotonic()
    model = pilot.installed_model()
    require(model is not None, "smoke_model_missing")
    evidence = result if result is not None else {}
    history = evidence.setdefault("scheduler_observations", [])

    def observe():
        observed = pilot.running_observation(model, timeout=3)
        state = observed.get("state")
        other = observed.get("other_count")
        safe_states = {"exact", "absent", "invalid", "ambiguous", "digest_mismatch",
                       "ollama_ps_timeout", "ollama_ps_unreachable", "ollama_ps_transport_error"}
        history.append({"state": state if state in safe_states else "unverified",
                        "other_count": other if type(other) is int and other >= 0 else None})
        return state, other

    def eligible(state, other):
        return state in ("exact", "absent") and type(other) is int and other == 0

    state, other = observe()
    if eligible(state, other):
        return model
    if wait and state in ("exact", "absent") and type(other) is int and other > 0:
        expiry = resident_expiry(model, other)
        evidence["resident_expiry"] = expiry
        if expiry["classification"] == "within_budget":
            # Do not consume the reservation or extend the no-progress deadline.
            # Preserve three seconds for the final GET and one for overhead.
            require(monotonic() - started + expiry["wait_seconds"] + 4
                    < PRE_ADMISSION_LIMIT_SECONDS, "smoke_expiry_deadline_exceeded")
            pause(expiry["wait_seconds"])
            require(monotonic() - started + 3 < PRE_ADMISSION_LIMIT_SECONDS,
                    "smoke_expiry_deadline_exceeded")
            state, other = observe()
            require(monotonic() - started < PRE_ADMISSION_LIMIT_SECONDS,
                    "smoke_expiry_deadline_exceeded")
            if eligible(state, other):
                evidence["natural_expiry_observed"] = True
                return model
            evidence["natural_expiry_observed"] = False
        elif expiry["classification"] == "resident_set_changed" and expiry.get("other_count") == 0:
            state, other = observe()
            if eligible(state, other):
                evidence["natural_expiry_observed"] = True
                return model
    raise WindowsStateError("smoke_scheduler_not_exclusive")


def recheck_under_lease(model, evidence):
    current = exact_model(evidence)
    require(current["digest"] == model["digest"], "smoke_model_changed")
    evidence["scheduler_rechecked_under_lease"] = True


def infer_once(root, claim, guard, private, model, result, *,
               reserve=WindowsReservation, create=create_private_directory, smoke=pilot.smoke,
               recheck=recheck_under_lease):
    # The durable operation claim is separate from the one canonical live lease.
    # No new attempt after a consumed claim, even if the live lease was released.
    require(not present(claim), "smoke_already_consumed")
    with reserve(root, guard) as lease:
        require(not present(claim), "smoke_already_consumed")
        recheck(model, result)
        created, _ = ensure_private(claim, private, guard, create)
        require(created, "smoke_claim_not_created")
        with reserve(claim, guard) as consumed:
            consumed.uncertain = True  # durable marker retained on success or failure
            result["one_shot_claim_persisted"] = True
            lease.uncertain = True  # uncertainty retains live lease until verified
            result["inference_attempted"] = True
            start = time.monotonic()
            result.update(smoke(model, result))
            require(result.get("exact_response") is True
                    and result.get("local_loaded_digest_verified") is True
                    and type(result.get("tokens_generated")) is int
                    and result["tokens_generated"] > 0, "smoke_result_unverified")
            require(result.get("running_during", {}).get("other_model_seen") is False
                    and result.get("running_after", {}).get("other_count") == 0,
                    "smoke_scheduler_changed_during_inference")
            result["elapsed_ms"] = round((time.monotonic() - start) * 1000)
            result["model_digest_prefix"] = model["digest"][:12]
            lease.uncertain = False
    require(not present(root / MARKER), "smoke_live_release_unverified")
    result["live_reservation_released"] = True
    result["inference_completed"] = True


def execute(phase, result):
    registry.require_owner()
    parent = Path(os.environ["LOCALAPPDATA"]) / "ReqSys"
    root = parent / ROOT_NAME
    shared = parent / "CommandGateway"
    claim = root / CLAIM_NAME
    source = Path(__file__).resolve().parent / "desktop_gitlab_capacity_claim.py"
    private = registry.WindowsPrivateFiles()
    guard = verified_guard(source)
    parent_guard = verified_creation_parent(source)
    require(present(root), "smoke_root_missing")
    with parent_guard(parent) as authority:
        require(authority is None, "creation_parent_file_authority_rejected")
        before = snapshot_shared(shared, private)
        try:
            validate_scope(root, shared, os.environ.get("REQSYS_OLLAMA_ADMISSION_STATE_DIR", ""))
            with guard(root):
                private.check(root)
                identity = directory_id(root)
                verify_marker(root / ("ollama-win-qual-" + QUALIFIED_RUN), private, guard)
                result["qualified_fixture_readback"] = True
                if phase == "infer":
                    require(not present(claim), "smoke_already_consumed")
                model = exact_model(result, wait=phase == "infer")
                if phase == "infer":
                    infer_once(root, claim, guard, private, model, result)
                else:
                    require(present(claim), "smoke_claim_missing")
                    verify_marker(claim, private, guard)
                    require(not present(root / MARKER), "smoke_live_release_unverified")
                    observed = pilot.running_observation(model)
                    require(observed["state"] == "exact" and observed["other_count"] == 0,
                            "smoke_independent_model_unverified")
                    result.update(independent_model_readback=True,
                                  model_digest_prefix=model["digest"][:12],
                                  live_reservation_released=True,
                                  one_shot_claim_readback=True)
                require(directory_id(root) == identity, "root_identity_changed")
        finally:
            result["shared_acl_unchanged"] = snapshot_shared(shared, private) == before
            require(result["shared_acl_unchanged"], "shared_directory_changed")


def main():
    phase = sys.argv[1] if len(sys.argv) == 2 else ""
    result = {"ok": False, "phase": phase if phase in ("infer", "readback") else "invalid",
              "qualified_run": QUALIFIED_RUN, "model": pilot.MODEL,
              "inference_attempted": False, "inference_completed": False,
              "cloud_fallback_configured": False, "model_pull_performed": False,
              "existing_acl_changes_performed": False, "privilege_elevation_performed": False}
    try:
        require(phase in ("infer", "readback") and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
                and bool(re.fullmatch(r"[1-9][0-9]{0,19}", os.environ.get("GITHUB_RUN_ID", ""))),
                "smoke_request_rejected")
        execute(phase, result)
        result["ok"] = True
    except Exception as exc:
        known = {"smoke_model_missing", "smoke_scheduler_not_exclusive", "smoke_already_consumed",
                 "smoke_claim_not_created", "smoke_result_unverified", "smoke_live_release_unverified",
                 "smoke_root_missing", "smoke_claim_missing", "smoke_independent_model_unverified",
                 "smoke_request_rejected", "smoke_model_changed",
                 "smoke_scheduler_changed_during_inference", "smoke_expiry_deadline_exceeded"}
        # PilotBlocked is generated by the existing closed-contract pilot.
        if isinstance(exc, pilot.PilotBlocked):
            result["reason"] = str(exc)
        elif isinstance(exc, WindowsStateError) and str(exc) in known:
            result["reason"] = str(exc)
        else:
            result["reason"] = safe_reason(exc)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
