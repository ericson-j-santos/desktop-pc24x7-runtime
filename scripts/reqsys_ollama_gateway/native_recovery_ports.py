"""Bind the existing owner-qualified reservation to the recovery activation.

No lock, network, credential or service installation is implemented here.
The trusted native launcher supplies a read-only snapshot of the same guarded
root and shared ACL on every admission. Never accept a request-provided port.
"""
from __future__ import annotations
from .recovery_activation import RecoveryActivation, RecoveryRequest
from .runtime_capacity_provider import ExistingReservationProvider


class NativeRecoveryBlocked(RuntimeError):
    pass


class NativeRecoveryPorts:
    def __init__(self, *, request, snapshot, reservation, installed_model, observe,
                 reservation_error):
        if (type(request) is not RecoveryRequest or not all(callable(x) for x in
                (snapshot, reservation, installed_model, observe))
                or not isinstance(reservation_error, type)
                or not issubclass(reservation_error, Exception)):
            raise NativeRecoveryBlocked('native_recovery_ports_invalid')
        self._request = request
        self._snapshot = snapshot
        self._identity = snapshot()
        if type(self._identity) is not tuple or len(self._identity) != 2:
            raise NativeRecoveryBlocked('native_recovery_identity_invalid')
        self._reservation = reservation
        self._installed = installed_model
        self._observe = observe
        self._error = reservation_error

    def attest_root(self):
        try:
            return self._snapshot() == self._identity
        except Exception:
            return False

    def _attest(self, request):
        return request == self._request and self.attest_root()

    def _factory(self, request):
        if not self._attest(request):
            raise NativeRecoveryBlocked('native_recovery_admission_revoked')
        return ExistingReservationProvider(
            reservation=self._reservation, attest_root=self.attest_root,
            installed_model=self._installed, observe=self._observe,
            expected_model='qwen2.5-coder:7b', expected_digest=request.model_digest,
            reservation_error=self._error)

    def _readback(self, app, provider, request):
        return (self._attest(request) and
                getattr(app.state, 'capacity_provider', None) is provider)

    def activate(self, app, raw):
        return RecoveryActivation(app=app, attest=self._attest,
                                  provider_factory=self._factory,
                                  readback=self._readback).activate(raw)
