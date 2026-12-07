"""Create-only DEV reservation root. No existing ACL edits, token changes or inference."""
from __future__ import annotations
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import stat
import sys
import register_reqsys_dev_owner_actions as registry
from apply_owner_risk3_file_acl_repair import security_text
from qualify_windows_reservation import qualify
from reqsys_ollama_gateway.windows_reservation import (
    MARKER, GUARD_SHA256, WindowsStateError, _GUARD_REASON_CODES, _identity, verified_guard, verified_creation_parent, CREATION_PARENT_SHA256,
)

ROOT_NAME = "OllamaReservationDev"
PRIOR_RUN = "47748845516"


def require(ok, reason):
    if not ok:
        raise WindowsStateError(reason)


def present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def directory_id(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
            and bool(info.st_ino), "directory_identity_rejected")
    return info.st_dev, info.st_ino


def snapshot_shared(path, private):
    before = directory_id(path)
    descriptor = security_text(path, private)
    require(directory_id(path) == before, "shared_directory_changed")
    return before, descriptor


def create_private_directory(path, private):
    """Reuse reviewed descriptor, supplied at CreateDirectoryW time only."""
    pointer = ctypes.c_void_p
    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", pointer),
                    ("inherit_handle", wintypes.BOOL)]
    kernel = private.kernel
    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    kernel.CreateDirectoryW.restype = wintypes.BOOL
    descriptor = pointer()
    try:
        require(private.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            private.directory_sddl, 1, ctypes.byref(descriptor), None), "private_descriptor_failed")
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        require(kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)),
                "private_create_failed_no_repair")
    finally:
        if descriptor.value:
            kernel.LocalFree(descriptor)


def ensure_private(path, private, guard, create=create_private_directory):
    created = not present(path)
    if created:
        create(path, private)
    before = directory_id(path)
    with guard(path):
        private.check(path)
        require(directory_id(path) == before, "directory_identity_rejected")
    return created, before


def validate_scope(root, shared, configured):
    if configured:
        require(os.path.normcase(os.path.abspath(configured)) ==
                os.path.normcase(os.path.abspath(root)), "existing_live_root_conflict")
    require(not present(shared / MARKER) and not present(root / MARKER),
            "existing_reservation_requires_reconciliation")


def verify_marker(fixture, private, guard):
    with guard(fixture) as verify:
        private.check(fixture)
        marker = fixture / MARKER
        require({item.name for item in fixture.iterdir()} == {MARKER}, "fixture_contents_unexpected")
        before = _identity(marker.lstat())
        with marker.open("rb") as stream:
            verify(stream.fileno())
            require(_identity(os.fstat(stream.fileno())) == before, "fixture_marker_changed")
            require(re.fullmatch(rb"reservation-v1:[0-9a-f]{32}\n", stream.read(128)) is not None,
                    "fixture_marker_invalid")
        require(_identity(marker.lstat()) == before, "fixture_marker_changed")


def execute(parent, run_id, phase, private, guard, source, receipt,
            create=create_private_directory, qualification=qualify, *, parent_guard):
    root = parent / ROOT_NAME
    shared = parent / "CommandGateway"
    fixture = root / ("ollama-win-qual-" + run_id)
    original_create = create
    def create(path, descriptor):
        original_create(path, descriptor)
        receipt["root_creation_api_succeeded" if path == root else "fixture_creation_api_succeeded"] = True

    receipt["stage"] = "parent"
    with parent_guard(parent) as authority:
        require(authority is None, "creation_parent_file_authority_rejected")
        receipt["creation_parent_verified"] = True
        original = snapshot_shared(shared, private)
        try:
            receipt["stage"] = "scope"
            validate_scope(root, shared, os.environ.get("REQSYS_OLLAMA_ADMISSION_STATE_DIR", ""))
            receipt["stage"] = "root"
            if phase == "readback":
                require(present(root), "root_missing")
                # Explicitly forbid creation even if the target disappears.
                def no_create(*args):
                    raise WindowsStateError("unexpected_root_creation")
                created, identity = ensure_private(root, private, guard, no_create)
                require(not created, "unexpected_root_creation")
            else:
                receipt["root_creation_attempted"] = not present(root)
                if receipt.get("require_existing_root"):
                    require(present(root), "prior_private_root_missing")
                    def existing_only(*args):
                        raise WindowsStateError("prior_private_root_missing")
                    created, identity = ensure_private(root, private, guard, existing_only)
                else:
                    created, identity = ensure_private(root, private, guard, create)
                receipt["root_created"] = created
                # Replay must never recreate a lost directory.
                def no_create(*args):
                    raise WindowsStateError("unexpected_root_creation")
                replay_created, replay_identity = ensure_private(root, private, guard, no_create)
                require(not replay_created and identity == replay_identity, "root_replay_changed")
                receipt["root_replay_verified"] = True
            receipt["private_root_verified"] = True
            with guard(root):
                validate_scope(root, shared, os.environ.get("REQSYS_OLLAMA_ADMISSION_STATE_DIR", ""))
                receipt["stage"] = "fixture"
                if phase == "provision":
                    require(not present(fixture), "fixture_already_exists_no_retry")
                    fixture_created, _ = ensure_private(fixture, private, guard, create)
                    require(fixture_created, "fixture_creation_not_verified")
                    receipt["fixture_created"] = True
                    result = qualification(fixture, source)
                    expected = ("ok", "native_windows", "private_root_verified",
                                "exclusive_create_verified", "release_verified",
                                "process_crash_marker_retained", "crash_replay_blocked")
                    require(all(result.get(key) is True for key in expected), "qualification_incomplete")
                    receipt["qualification"] = {key: True for key in expected}
                verify_marker(fixture, private, guard)
                require(not present(root / MARKER), "live_marker_unexpected")
                receipt["fixture_marker_readback"] = True
            require(directory_id(root) == identity, "root_identity_changed")
        finally:
            receipt["shared_acl_unchanged"] = snapshot_shared(shared, private) == original
            require(receipt["shared_acl_unchanged"], "shared_directory_changed")
    receipt["stage"] = "complete"
    receipt["ok"] = True


def safe_reason(exc):
    stable = {
        "directory_identity_rejected", "shared_directory_changed", "private_descriptor_failed",
        "private_create_failed_no_repair", "existing_live_root_conflict",
        "existing_reservation_requires_reconciliation", "root_missing", "unexpected_root_creation",
        "root_replay_changed", "fixture_already_exists_no_retry", "fixture_creation_not_verified",
        "qualification_incomplete", "fixture_contents_unexpected", "fixture_marker_changed",
        "fixture_marker_invalid", "live_marker_unexpected", "root_identity_changed",
        "windows_owner_mismatch", "fixed_windows_host_required", "fixed_localappdata_required",
        "private_acl_not_exclusive", "private_acl_read_failed", "reparse_path_blocked",
        "inference_capacity_reserved_or_uncertain", "windows_reservation_identity_invalid",
        "windows_reservation_identity_changed", "windows_reservation_readback_mismatch",
        "windows_reservation_release_unverified", "lock_negative_failed", "release_not_verified",
        "crash_persistence_not_verified", "crash_negative_failed", "reservation_missing",
        "fixture_root_must_be_empty", "windows_guard_source_invalid", "windows_guard_source_mismatch",
        "request_rejected", "creation_parent_file_authority_rejected",
        "windows_reservation_creation_scope_rejected", "windows_reservation_descriptor_failed",
        "windows_reservation_create_failed", "prior_private_root_missing", "prior_fixture_missing"
    }
    stable.update(f"windows_state_security_unverified:{phase}:{code}"
                  for phase in ("file", "root_or_ancestor")
                  for code in _GUARD_REASON_CODES | {"UNCLASSIFIED"})
    if isinstance(exc, (WindowsStateError, registry.OperationError)) and str(exc) in stable:
        return str(exc)
    return "provision_unclassified"


def main():
    receipt = {"ok": False, "prior_run": PRIOR_RUN, "guard_sha256": GUARD_SHA256,
               "stage": "admission", "root_creation_attempted": False, "root_created": False,
               "creation_parent_verified": False, "creation_parent_sha256": CREATION_PARENT_SHA256,
               "root_creation_api_succeeded": False, "fixture_creation_api_succeeded": False,
               "fixture_created": False, "shared_acl_unchanged": None,
               "existing_acl_changes_performed": False, "privilege_elevation_performed": False,
               "inference_calls": 0, "inference_authorized_by_this_receipt": False,
               "power_failure_proven": False}
    try:
        require(len(sys.argv) == 2 and sys.argv[1] in ("provision", "readback") and
                bool(re.fullmatch(r"[1-9][0-9]{0,19}", os.environ.get("GITHUB_RUN_ID", ""))) and
                os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "request_rejected")
        phase = sys.argv[1]
        receipt["phase"] = phase
        registry.require_owner()
        parent = Path(os.environ["LOCALAPPDATA"]) / "ReqSys"
        source = Path(__file__).resolve().parent / "desktop_gitlab_capacity_claim.py"
        # V8 created the root and an isolated failed fixture. Preserve both.
        root = parent / ROOT_NAME
        require(present(root), "prior_private_root_missing")
        prior_fixture = root / ("ollama-win-qual-" + PRIOR_RUN)
        require(present(prior_fixture), "prior_fixture_missing")
        directory_id(prior_fixture)
        receipt["require_existing_root"] = True
        execute(parent, os.environ["GITHUB_RUN_ID"], phase, registry.WindowsPrivateFiles(),
                verified_guard(source), source, receipt,
                parent_guard=verified_creation_parent(source))
    except Exception as exc:
        receipt["ok"] = False
        receipt["reason"] = safe_reason(exc)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
