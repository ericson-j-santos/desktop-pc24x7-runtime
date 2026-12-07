"""One isolated physical reservation test. No inference, ACL or live-state changes."""
from __future__ import annotations
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

from qualify_windows_reservation import qualify, require
from reqsys_ollama_gateway.windows_reservation import GUARD_SHA256, verified_guard

def main():
    try:
        require(os.name == "nt" and socket.gethostname().upper() == "DESKTOP-PDQK954", "physical_windows_host_required")
        require(len(sys.argv) == 2 and bool(re.fullmatch(r"[1-9][0-9]{0,19}", sys.argv[1])), "run_id_required")
        run_id = sys.argv[1]
        source_repo = Path(__file__).resolve().parents[1]
        # Recover exact canonical Git bytes, independent of checkout line endings.
        raw = subprocess.check_output(
            ["git", "-C", str(source_repo), "show", "HEAD:scripts/desktop_gitlab_capacity_claim.py"],
            timeout=10,
        )
        require(hashlib.sha256(raw).hexdigest() == GUARD_SHA256, "canonical_guard_mismatch")
        parent = Path(os.environ["LOCALAPPDATA"]) / "ReqSys" / "CommandGateway"
        # The existing private state root must pass the canonical native guard
        # before any fixture is created. No permission or owner changes.
        original = source_repo / "scripts" / "desktop_gitlab_capacity_claim.py"
        # Exact checkout bytes or fail closed; never execute unverified source.
        guard = verified_guard(original)
        fixture = parent / ("ollama-win-qual-" + run_id)
        live = os.environ.get("REQSYS_OLLAMA_ADMISSION_STATE_DIR", "")
        if live:
            live_path = Path(live).resolve(strict=False)
            require(live_path != fixture and live_path not in fixture.parents and fixture not in live_path.parents,
                    "live_state_root_rejected")
        with guard(parent):
            fixture.mkdir(exist_ok=False)
        # Original qualification is unchanged. Its crash marker is retained
        # only inside this newly created run-specific fixture.
        receipt = qualify(fixture, original)
        receipt["fixture_run_id"] = run_id
        receipt["guard_sha256"] = GUARD_SHA256
        print(json.dumps(receipt, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "reason": str(exc) if exc.__class__.__name__ == "WindowsStateError" else type(exc).__name__, "ollama_calls": 0, "acl_changed": False}, sort_keys=True))
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
