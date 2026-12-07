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
                        except module.ClaimError:
                            raise WindowsStateError("windows_state_security_unverified") from None
                    yield checked
            except module.ClaimError:
                raise WindowsStateError("windows_state_security_unverified") from None
        return guarded
    except (OSError, AttributeError, ValueError, SyntaxError, subprocess.SubprocessError):
        raise WindowsStateError("windows_guard_source_invalid") from None


def _identity(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_ino
            or getattr(info, "st_file_attributes", 0) & 0x400):
        raise WindowsStateError("windows_reservation_identity_invalid")
    return info.st_dev, info.st_ino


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
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            try:
                fd = os.open(self.marker, flags, 0o600)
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
