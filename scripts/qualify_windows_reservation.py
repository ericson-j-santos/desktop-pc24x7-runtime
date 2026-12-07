"""One-shot native qualification. No Ollama calls, ACL changes or service install.

The caller must admit the exact host, checkout, dedicated private fixture root,
canonical guard bytes, session and Gateway. The fixture root is not a live
reservation directory. No success receipt is emitted for portable mocks.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

from reqsys_ollama_gateway.windows_reservation import (
    MARKER, WindowsReservation, WindowsStateError, verified_guard,
)


def require(condition, reason):
    if not condition:
        raise WindowsStateError(reason)


def qualify(root: Path, source: Path, *, crash_child=False):
    require(os.name == "nt" and socket.gethostname().upper() == "DESKTOP-PDQK954",
            "physical_windows_host_required")
    require(root.is_absolute() and root.name.startswith("ollama-win-qual-") and
            len(root.name) <= 100, "dedicated_fixture_root_required")
    live = os.environ.get("REQSYS_OLLAMA_ADMISSION_STATE_DIR", "")
    require(not live or os.path.normcase(os.path.abspath(live)) !=
            os.path.normcase(os.path.abspath(root)), "live_state_root_rejected")
    guard = verified_guard(source)
    with guard(root):
        require(not any(root.iterdir()), "fixture_root_must_be_empty")
    if crash_child:
        lease = WindowsReservation(root, guard)
        lease.__enter__()
        os._exit(0)  # Abrupt own fixture process exit; never kills any other process.
    marker = root / MARKER
    with WindowsReservation(root, guard):
        require(marker.is_file(), "reservation_missing")
        try:
            with WindowsReservation(root, guard):
                raise WindowsStateError("second_owner_admitted")
        except WindowsStateError as exc:
            require(str(exc) == "inference_capacity_reserved_or_uncertain", "lock_negative_failed")
    require(not os.path.lexists(marker), "release_not_verified")
    child = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--root", str(root),
         "--guard", str(source), "--crash-child"],
        capture_output=True, timeout=45, check=False,
    )
    require(child.returncode == 0 and marker.is_file(), "crash_persistence_not_verified")
    try:
        with WindowsReservation(root, guard):
            raise WindowsStateError("crashed_owner_replaced")
    except WindowsStateError as exc:
        require(str(exc) == "inference_capacity_reserved_or_uncertain", "crash_negative_failed")
    # Preserve the consumed fixture marker as evidence. No live marker is removed.
    return {"ok": True, "native_windows": True, "host": "DESKTOP-PDQK954",
            "private_root_verified": True, "exclusive_create_verified": True,
            "release_verified": True, "process_crash_marker_retained": True,
            "crash_replay_blocked": True, "ollama_calls": 0,
            "acl_changed": False, "power_failure_proven": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--guard", required=True, type=Path)
    parser.add_argument("--crash-child", action="store_true")
    args = parser.parse_args()
    try:
        result = qualify(args.root, args.guard, crash_child=args.crash_child)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        # Only known stable class code; do not publish paths, ACLs or tokens.
        print(json.dumps({"ok": False, "reason": type(exc).__name__, "ollama_calls": 0}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
