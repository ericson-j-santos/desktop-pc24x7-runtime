"""One governed DEV smoke using the already qualified Windows reservation."""
from __future__ import annotations
import json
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


def exact_model():
    model = pilot.installed_model()
    require(model is not None, "smoke_model_missing")
    observed = pilot.running_observation(model)
    require(observed["state"] in ("exact", "absent") and observed["other_count"] == 0,
            "smoke_scheduler_not_exclusive")
    return model


def infer_once(root, claim, guard, private, model, result, *,
               reserve=WindowsReservation, create=create_private_directory, smoke=pilot.smoke):
    # The durable operation claim is separate from the one canonical live lease.
    # No new attempt after a consumed claim, even if the live lease was released.
    require(not present(claim), "smoke_already_consumed")
    with reserve(root, guard) as lease:
        require(not present(claim), "smoke_already_consumed")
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
                model = exact_model()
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
                 "smoke_request_rejected"}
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
