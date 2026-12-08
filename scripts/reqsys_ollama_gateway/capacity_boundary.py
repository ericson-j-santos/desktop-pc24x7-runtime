"""Integration boundary for the existing host-owned capacity reservation.

No lock implementation, host discovery, credentials, model or CAS access here.
The trusted runtime composition must bind the already qualified Windows
reservation and provide independently verified completion. Absent or invalid
composition fails closed. This is an isolated integration proof, not an
installed or admitted provider.
"""
from __future__ import annotations
from collections.abc import Callable
from typing import Any


class CapacityBlocked(RuntimeError):
    pass


def forward_reserved(provider: Any, model: str, correlation_id: str,
                     forward: Callable[[], dict[str, object]]) -> dict[str, object]:
    if (provider is None or not callable(getattr(provider, "reserve", None))
            or not callable(getattr(provider, "verify_completion", None))):
        raise CapacityBlocked("capacity_provider_not_admitted")
    # Reserve before any upstream call. The provider is trusted runtime
    # configuration, never supplied in the HTTP request.
    with provider.reserve(model, correlation_id) as lease:
        if getattr(lease, "uncertain", None) is not False:
            raise CapacityBlocked("capacity_lease_unverified")
        # Once a request could reach the daemon, absence of a verified result
        # must retain the reservation. Never replay an uncertain inference.
        lease.uncertain = True
        result = forward()
        if (result.get("model") != model
                or provider.verify_completion(lease, model, correlation_id, result) is not True):
            raise CapacityBlocked("capacity_completion_unverified")
        lease.uncertain = False
    return result
