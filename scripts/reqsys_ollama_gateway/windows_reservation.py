"""Windows adapter for the existing Runtime Windows private-root guard.

The source is immutable, checked against the canonical SHA-256 before use.
No ACL or token repair. A preexisting private local NTFS root is required.
File creation is atomic; an uncertain dispatch leaves the file in place.
Same-identity processes must be trusted. Process-crash persistence is not a
claim of survival across storage/power failure.
"""
from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import ModuleType
from uuid import uuid4

# Runtime main 1ae2773bea5ffc8dba603d8ae3c07137ce345017,
# scripts/desktop_gitlab_capacity_claim.py, Git blob 1d32f565481ad000a8e5d4b282b5972414249114.
GUARD_SHA256 = "cd868f7bae86d46ea2f4d656eeab09982630c2dfdc7efcc91344d657891aceb2"
MARKER = "ollama-11434.reserved"


class WindowsStateError(RuntimeError):
    pass


# Fixed, non-sensitive ClaimError codes from canonical guard blob 1d32f565.
# Never forward arbitrary exception messages, paths, SIDs or ACL descriptors.
_GUARD_REASON_CODES = frozenset({
    "REPARSE_REJECTED", "FILE_TYPE_REJECTED", "HARDLINK_REJECTED",
    "LOCAL_WINDOWS_ROOT_REQUIRED", "FIXED_LOCAL_VOLUME_REQUIRED",
    "SUPPORTED_PERSISTENT_FILESYSTEM_REQUIRED", "TOKEN_IDENTITY_UNAVAILABLE",
    "TOKEN_IDENTITY_INVALID", "OS_TRUST_SID_UNAVAILABLE",
    "AUDIT_DIRECTORY_HANDLE_UNAVAILABLE", "DIRECTORY_HANDLE_INFO_UNAVAILABLE",
    "DIRECTORY_HANDLE_IDENTITY_REJECTED", "AUDIT_SECURITY_UNAVAILABLE",
    "AUDIT_OWNER_REJECTED", "NULL_DACL_REJECTED", "DACL_INVALID",
    "DACL_ACE_UNAVAILABLE", "DACL_ACE_UNSUPPORTED",
    "DACL_OTHER_PRINCIPAL_REJECTED", "ANCESTOR_MUTATION_GRANT_REJECTED",
    "DACL_CURRENT_IDENTITY_REQUIRED",
})


def _guard_failure(error, phase):
    code = error.args[0] if len(error.args) == 1 else None
    if type(code) is not str or code not in _GUARD_REASON_CODES:
        code = "UNCLASSIFIED"
    return WindowsStateError(f"windows_state_security_unverified:{phase}:{code}")


def verified_guard(source: Path):
    """Load only the reviewed canonical module, not configurable executable code."""
    try:
        if not source.is_absolute() or source.name != "desktop_gitlab_capacity_claim.py":
            raise WindowsStateError("windows_guard_source_invalid")
        # The physical checkout has twice failed byte-integrity verification,
        # even when its Git object passed. Load only the pinned Git blob.
        # Never normalize, execute or substitute the materialized worktree file.
        repo = Path(__file__).resolve().parents[2]
        if source != repo / "scripts" / "desktop_gitlab_capacity_claim.py":
            raise WindowsStateError("windows_guard_source_invalid")
        raw = subprocess.check_output(
            ["git", "-C", str(repo), "cat-file", "blob",
             "1d32f565481ad000a8e5d4b282b5972414249114"],
            timeout=10,
        )
        if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != GUARD_SHA256:
            raise WindowsStateError("windows_guard_source_mismatch")
        module = ModuleType("_reqsys_verified_runtime_guard")
        module.__file__ = str(source)
        exec(compile(raw, str(source), "exec"), module.__dict__)  # noqa: S102
        @contextmanager
        def guarded(root):
            try:
                with module.windows_private_root(root) as verify:
                    def checked(fd):
                        try:
                            verify(fd)
                        except module.ClaimError as error:
                            raise _guard_failure(error, "file") from None
                    yield checked
            except module.ClaimError as error:
                raise _guard_failure(error, "root_or_ancestor") from None
        return guarded
    except (OSError, AttributeError, ValueError, SyntaxError, subprocess.SubprocessError):
        raise WindowsStateError("windows_guard_source_invalid") from None


# V8 ancestor-only capability. Strict reservation verification continues to load
# the immutable original guard above, not this additional entry point.
CREATION_PARENT_BLOB = "89543bde77c8e24d6868c375754b1e936f723bc6"
CREATION_PARENT_SHA256 = "850489aee7612695835ef3cddbb473da1e9fcc0cca30c1983630284dd9565e59"


def verified_creation_parent(source: Path):
    """Load the exact reviewed ancestor-only capability, with no file authority."""
    try:
        repo = Path(__file__).resolve().parents[2]
        if source != repo / "scripts" / "desktop_gitlab_capacity_claim.py":
            raise WindowsStateError("windows_guard_source_invalid")
        raw = subprocess.check_output(
            ["git", "-C", str(repo), "cat-file", "blob", CREATION_PARENT_BLOB], timeout=10,
        )
        if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != CREATION_PARENT_SHA256:
            raise WindowsStateError("windows_guard_source_mismatch")
        module = ModuleType("_reqsys_verified_creation_parent")
        module.__file__ = str(source)
        exec(compile(raw, str(source), "exec"), module.__dict__)
        capability = module.windows_creation_parent
        if not callable(capability):
            raise WindowsStateError("windows_guard_source_invalid")
    except (OSError, AttributeError, ValueError, SyntaxError, subprocess.SubprocessError):
        raise WindowsStateError("windows_guard_source_invalid") from None

    @contextmanager
    def guarded(parent):
        try:
            with capability(parent) as authority:
                if authority is not None:
                    raise WindowsStateError("creation_parent_file_authority_rejected")
                yield None
        except module.ClaimError as error:
            raise _guard_failure(error, "root_or_ancestor") from None
    return guarded


def _identity(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_ino
            or getattr(info, "st_file_attributes", 0) & 0x400):
        raise WindowsStateError("windows_reservation_identity_invalid")
    return info.st_dev, info.st_ino


def _create_reservation_fd(path: Path):
    """Create a new marker with the current user's owner and protected DACL.
    
    Never open an existing marker, edit its security, or change token privileges.
    The caller already holds the canonical strict directory guard.
    """
    if os.name != "nt" or path.name != MARKER or not path.is_absolute():
        raise WindowsStateError("windows_reservation_creation_scope_rejected")
    import ctypes
    from ctypes import wintypes
    import msvcrt
    from register_reqsys_dev_owner_actions import WindowsPrivateFiles
    private = WindowsPrivateFiles()
    pointer = ctypes.c_void_p
    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", pointer),
                    ("inherit_handle", wintypes.BOOL)]
    kernel = private.kernel
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.POINTER(SecurityAttributes), wintypes.DWORD,
                                  wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    descriptor = pointer()
    handle = None
    invalid = ctypes.c_void_p(-1).value
    try:
        # Existing, reviewed current-user/SYSTEM descriptor. Owner is explicit.
        if not private.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                private.sddl, 1, ctypes.byref(descriptor), None):
            raise WindowsStateError("windows_reservation_descriptor_failed")
        attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = kernel.CreateFileW(str(path), 0xC0020000, 3, ctypes.byref(attrs), 1, 0x80, None)
        if handle is None or handle == invalid:
            error = ctypes.get_last_error()
            if error in (80, 183):
                raise FileExistsError("reservation_exists")
            raise WindowsStateError("windows_reservation_create_failed")
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | getattr(os, "O_BINARY", 0))
        handle = None  # descriptor owns the handle now
        return fd
    finally:
        if handle is not None and handle != invalid:
            kernel.CloseHandle(handle)
        if descriptor.value:
            kernel.LocalFree(descriptor)


class WindowsReservation:
    def __init__(self, root: Path, guard):
        self.root = root
        self.guard = guard
        self.marker = root / MARKER
        self.uncertain = False
        self._stack = ExitStack()
        self._stream = None
        self._verify = None
        self._id = None
        self._payload = ("reservation-v1:" + uuid4().hex + "\n").encode("ascii")

    def _readback(self):
        if _identity(self.marker.lstat()) != self._id:
            raise WindowsStateError("windows_reservation_identity_changed")
        with self.marker.open("rb") as stream:
            self._verify(stream.fileno())
            if _identity(os.fstat(stream.fileno())) != self._id:
                raise WindowsStateError("windows_reservation_identity_changed")
            if stream.read(len(self._payload) + 1) != self._payload:
                raise WindowsStateError("windows_reservation_readback_mismatch")
        if _identity(self.marker.lstat()) != self._id:
            raise WindowsStateError("windows_reservation_identity_changed")

    def __enter__(self):
        try:
            # Canonical guard pins ancestors and verifies owner/DACL/NTFS.
            self._verify = self._stack.enter_context(self.guard(self.root))
            if not callable(self._verify):
                raise WindowsStateError("windows_reservation_verifier_required")
            try:
                fd = _create_reservation_fd(self.marker)
            except FileExistsError:
                raise WindowsStateError("inference_capacity_reserved_or_uncertain") from None
            self._stream = self._stack.enter_context(os.fdopen(fd, "w+b"))
            self._verify(fd)
            self._id = _identity(os.fstat(fd))
            self._stream.write(self._payload)
            self._stream.flush()
            os.fsync(fd)
            self._readback()
            return self
        except BaseException:
            # Never erase partially persisted or unverified ownership.
            self._stack.close()
            raise

    def __exit__(self, *_):
        try:
            if not self.uncertain:
                self._verify(self._stream.fileno())
                self._readback()
                # Keep canonical directory handles pinned during removal.
                self._stream.close()
                if _identity(self.marker.lstat()) != self._id:
                    raise WindowsStateError("windows_reservation_identity_changed")
                self.marker.unlink()
                if os.path.lexists(self.marker):
                    raise WindowsStateError("windows_reservation_release_unverified")
        finally:
            self._stack.close()
