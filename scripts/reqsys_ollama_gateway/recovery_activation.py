"""DEV startup composition for the existing capacity provider.

This is a startup-only capability, not an HTTP endpoint, scheduler, installer,
lock implementation or credential issuer. Call it from an admitted, serialized
Runtime launcher *before* serving requests. The trusted launcher supplies
attestation and readback ports from its existing control plane; request data
is never evidence of authority. No Ollama operation is needed to bind.
"""
from __future__ import annotations
from dataclasses import dataclass
import re
from typing import Any

from .runtime_capacity_provider import ExistingReservationProvider, bind_existing_provider


class RecoveryBlocked(RuntimeError):
    """Stable, non-sensitive recovery rejection."""


@dataclass(frozen=True)
class RecoveryRequest:
    schema_version: int
    action: str
    host: str
    environment: str
    runtime_sha: str
    gateway_sha: str
    artifact_sha256: str
    model_digest: str
    request_id: str
    correlation_id: str
    idempotency_key: str

    @classmethod
    def parse(cls, raw: Any) -> RecoveryRequest:
        if type(raw) is not dict or set(raw) != set(cls.__dataclass_fields__):
            raise RecoveryBlocked('recovery_request_schema')
        if type(raw['schema_version']) is not int or raw['schema_version'] != 1:
            raise RecoveryBlocked('recovery_request_version')
        if any(type(raw[k]) is not str for k in raw if k != 'schema_version'):
            raise RecoveryBlocked('recovery_request_type')
        if (raw['action'], raw['host'], raw['environment']) != (
                'ollama-capacity-bind-dev', 'DESKTOP-PDQK954', 'DEV'):
            raise RecoveryBlocked('recovery_scope_denied')
        for key, pattern in (('runtime_sha', r'[0-9a-f]{40}'),
                             ('gateway_sha', r'[0-9a-f]{40}'),
                             ('artifact_sha256', r'[0-9a-f]{64}'),
                             ('model_digest', r'[0-9a-f]{64}'),
                             ('request_id', r'[a-z0-9][a-z0-9-]{7,95}'),
                             ('correlation_id', r'[a-z0-9][a-z0-9-]{7,95}'),
                             ('idempotency_key', r'[0-9a-f]{64}')):
            if not re.fullmatch(pattern, raw[key]):
                raise RecoveryBlocked('recovery_request_invalid')
        return cls(**raw)


@dataclass(frozen=True)
class _Binding:
    request: RecoveryRequest
    provider: ExistingReservationProvider


class RecoveryActivation:
    """Use an existing owner-bound provider; no live hot swap or marker edits.

    The caller must serialize startup using the canonical Runtime ownership
    mechanism. State here is process-local and does not replace the durable
    broker/lease journal. Never resume dependent tasks on the binding receipt.
    """
    def __init__(self, *, app, attest, provider_factory, readback):
        if not all(callable(p) for p in (attest, provider_factory, readback)):
            raise RecoveryBlocked('recovery_ports_unavailable')
        self._app = app
        self._attest = attest
        self._factory = provider_factory
        self._readback = readback

    def _check(self, request):
        try:
            ok = self._attest(request) is True
        except Exception:
            ok = False
        if not ok:
            raise RecoveryBlocked('recovery_admission_unverified')

    def _verify(self, request, provider):
        self._check(request)
        try:
            ok = self._readback(self._app, provider, request) is True
        except Exception:
            ok = False
        if not ok or getattr(self._app.state, 'capacity_provider', None) is not provider:
            raise RecoveryBlocked('recovery_binding_readback_unverified')

    @staticmethod
    def _receipt(request, status):
        return {'request_id':request.request_id, 'runtime_sha':request.runtime_sha,
                'gateway_sha':request.gateway_sha, 'artifact_sha256':request.artifact_sha256,
                'correlation_id':request.correlation_id, 'idempotency_key':request.idempotency_key,
                'status':status, 'scope':'startup_binding_only',
                'resume_authorized':False, 'operational_acceptance':False}

    def activate(self, raw):
        request = RecoveryRequest.parse(raw)
        self._check(request)
        state = self._app.state
        provider = getattr(state, 'capacity_provider', None)
        binding = getattr(state, 'recovery_binding', None)
        if provider is not None or binding is not None:
            if (type(binding) is not _Binding or binding.request != request
                    or binding.provider is not provider):
                raise RecoveryBlocked('recovery_binding_conflict')
            self._verify(request, provider)
            return self._receipt(request, 'already_bound')
        candidate = None
        record = None
        try:
            candidate = self._factory(request)
            if (type(candidate) is not ExistingReservationProvider
                    or candidate._model != 'qwen2.5-coder:7b'
                    or candidate._digest != request.model_digest):
                raise RecoveryBlocked('recovery_provider_invalid')
            self._check(request)
            bind_existing_provider(self._app, candidate)
            record = _Binding(request, candidate)
            state.recovery_binding = record
            self._verify(request, candidate)
        except Exception as error:
            # Undo only the binding created here. Never replace a pre-existing
            # provider, delete the physical reservation or force model unload.
            if candidate is not None and getattr(state, 'capacity_provider', None) is candidate:
                state.capacity_provider = None
            if record is not None and getattr(state, 'recovery_binding', None) is record:
                state.recovery_binding = None
            if isinstance(error, RecoveryBlocked):
                raise
            raise RecoveryBlocked('recovery_binding_failed') from None
        return self._receipt(request, 'bound')
