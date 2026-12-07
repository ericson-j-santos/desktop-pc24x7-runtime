"""Read-only classification of the already executed V5 Windows fixture."""
from __future__ import annotations
import json
import os
import socket
from pathlib import Path

from reqsys_ollama_gateway.windows_reservation import (
    GUARD_SHA256, MARKER, WindowsStateError, _GUARD_REASON_CODES, _identity, verified_guard,
)

PRIOR_RUN = "47729633569"


def observe(parent, guard):
    stage = "parent"
    receipt = {"read_only": True, "prior_run": PRIOR_RUN,
               "ollama_calls": 0, "acl_changed": False,
               "reservation_created": False, "ok": False}
    try:
        with guard(parent):
            stage = "fixture"
            fixture = parent / ("ollama-win-qual-" + PRIOR_RUN)
            try:
                fixture.lstat()
            except FileNotFoundError:
                return {**receipt, "stage": stage, "reason": "prior_fixture_absent"}
            with guard(fixture) as verify:
                stage = "marker"
                marker = fixture / MARKER
                try:
                    before = _identity(marker.lstat())
                except FileNotFoundError:
                    return {**receipt, "stage": stage, "reason": "prior_marker_absent"}
                with marker.open("rb") as stream:
                    verify(stream.fileno())
                    if _identity(os.fstat(stream.fileno())) != before:
                        raise WindowsStateError("windows_reservation_identity_changed")
                if _identity(marker.lstat()) != before:
                    raise WindowsStateError("windows_reservation_identity_changed")
        return {**receipt, "stage": "complete", "reason": "prior_rejection_not_reproduced"}
    except WindowsStateError as error:
        reason = str(error)
        allowed = {f"windows_state_security_unverified:{phase}:{code}"
                   for phase in ("file", "root_or_ancestor")
                   for code in _GUARD_REASON_CODES | {"UNCLASSIFIED"}}
        if reason not in allowed | {"windows_reservation_identity_invalid", "windows_reservation_identity_changed"}:
            reason = "diagnostic_unclassified"
        return {**receipt, "stage": stage, "reason": reason}
    except Exception:
        return {**receipt, "stage": stage, "reason": "diagnostic_unclassified"}


def main():
    try:
        if os.name != "nt" or socket.gethostname().upper() != "DESKTOP-PDQK954":
            raise WindowsStateError("physical_windows_host_required")
        source = Path(__file__).resolve().parent / "desktop_gitlab_capacity_claim.py"
        guard = verified_guard(source)
        parent = Path(os.environ["LOCALAPPDATA"]) / "ReqSys" / "CommandGateway"
        receipt = observe(parent, guard)
        receipt["guard_sha256"] = GUARD_SHA256
    except Exception:
        receipt = {"ok": False, "read_only": True, "prior_run": PRIOR_RUN,
                   "reason": "diagnostic_precondition_rejected", "ollama_calls": 0,
                   "acl_changed": False, "reservation_created": False}
    print(json.dumps(receipt, sort_keys=True))
    return 2  # Observation is never a reservation or inference acceptance.


if __name__ == "__main__":
    raise SystemExit(main())
