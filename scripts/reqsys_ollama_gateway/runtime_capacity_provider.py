"""Compose the existing Runtime reservation, without creating a new lock.

Experimental integration boundary. Dependencies must be bound by the trusted
Runtime launcher, never from a request, environment-selected import or user
configuration. Binding is independent of Ollama, but is not host admission.
"""
from __future__ import annotations
from contextlib import contextmanager
import re

from .capacity_boundary import CapacityBlocked


class ExistingReservationProvider:
    def __init__(self, *, reservation, attest_root, installed_model, observe,
                 expected_model, expected_digest, reservation_error):
        if not all(callable(x) for x in (reservation, attest_root, installed_model, observe)):
            raise CapacityBlocked('runtime_composition_invalid')
        if not isinstance(expected_model, str) or not expected_model or not isinstance(expected_digest, str) or not re.fullmatch('[0-9a-f]{64}', expected_digest):
            raise CapacityBlocked('runtime_model_contract_invalid')
        self._reservation = reservation
        self._attest_root = attest_root
        self._installed = installed_model
        self._observe = observe
        self._model = expected_model
        self._digest = expected_digest
        self._reservation_error = reservation_error

    def _attest(self):
        if self._attest_root() is not True:
            raise CapacityBlocked('runtime_root_unverified')

    def _exact(self):
        model = self._installed()
        if type(model) is not dict or model.get('name') != self._model or model.get('digest') != self._digest:
            raise CapacityBlocked('runtime_model_unverified')
        return model

    @contextmanager
    def reserve(self, model, correlation_id):
        if model != self._model:
            raise CapacityBlocked('runtime_model_not_admitted')
        try:
            self._attest()
            with self._reservation() as lease:
                installed = self._exact()
                observed = self._observe(installed)
                if type(observed) is not dict or observed.get('state') not in ('exact', 'absent') or type(observed.get('other_count')) is not int or observed['other_count'] != 0:
                    raise CapacityBlocked('runtime_capacity_not_exclusive')
                yield lease
        except self._reservation_error:
            raise CapacityBlocked('runtime_reservation_unavailable') from None

    def verify_completion(self, lease, model, correlation_id, payload):
        if model != self._model or payload.get('model') != self._model or getattr(lease, 'uncertain', None) is not True:
            return False
        usage = payload.get('usage')
        if type(usage) is not dict or type(usage.get('completion_tokens')) is not int or usage['completion_tokens'] <= 0:
            return False
        try:
            self._attest()
            observed = self._observe(self._exact())
            return (type(observed) is dict and observed.get('state') == 'exact'
                    and type(observed.get('other_count')) is int and observed['other_count'] == 0)
        except (CapacityBlocked, self._reservation_error):
            return False


def bind_existing_provider(app, provider):
    """One-time trusted composition, no inference or model availability check."""
    if not isinstance(provider, ExistingReservationProvider) or getattr(app.state, 'capacity_provider', None) is not None:
        raise CapacityBlocked('runtime_composition_conflict')
    provider._attest()
    app.state.capacity_provider = provider
