"""Read-only, model-independent native qualification for TODO-39.

Only the existing V9 root and V9 fixture are read. The activation is isolated
in memory: no daemon, listener, token, lock mutation, inference or installation.
A live process must be admitted and deployed separately after this qualification.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
from reqsys_ollama_gateway.native_recovery_ports import NativeRecoveryPorts
from reqsys_ollama_gateway.recovery_activation import RecoveryRequest

HOST = 'DESKTOP-PDQK954'
REPO = 'ericson-j-santos/desktop-pc24x7-runtime'
REF = 'refs/heads/recovery/ollama-timeout-prevalidation-47708622531'
GATEWAY_SHA = 'daf11dd4063ba6299ffba5662c96f13c7015ba84'
MODEL_DIGEST = 'dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364'
QUALIFIED_RUN = '47813417552'
MODULE_HASHES = {
    'capacity_boundary.py':'514c99ed6b603a79d2d39f069549ae0df78ea277c4bbab2ad8256e026624f7cb',
    'runtime_capacity_provider.py':'793d084ab8fcb093e919fc8c288486bee29d3dc8c2eb8cb54063e26431e54e35',
    'recovery_activation.py':'939d16f77d44f4acc0e5610d539caa74c31e02cf3acd882bfb0ef1282231c099',
    'native_recovery_ports.py':'7f405f113db1e3abb26452b8d3d7674edaa0302012d9ab1642c0ca58e64aa444',
}


class QualificationBlocked(RuntimeError):
    pass


def need(condition, reason):
    if not condition:
        raise QualificationBlocked(reason)


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def verify_package(scripts=SCRIPTS):
    for name, expected in MODULE_HASHES.items():
        raw = (scripts / 'reqsys_ollama_gateway' / name).read_bytes()
        need(hashlib.sha256(raw).hexdigest() == expected, 'qualification_package_mismatch')
    return canonical_digest(MODULE_HASHES)


def request_for(phase, env, host, os_name, head, package):
    need(phase in ('bind', 'readback'), 'qualification_phase_invalid')
    need(os_name == 'nt' and host.upper() == HOST, 'qualification_host_invalid')
    need(env.get('GITHUB_ACTIONS') == 'true' and env.get('GITHUB_REPOSITORY') == REPO
         and env.get('GITHUB_REF') == REF and env.get('GITHUB_RUN_ATTEMPT') == '1',
         'qualification_execution_invalid')
    run = env.get('GITHUB_RUN_ID', '')
    sha = env.get('GITHUB_SHA', '')
    need(bool(re.fullmatch(r'[1-9][0-9]{0,19}', run)) and
         bool(re.fullmatch(r'[0-9a-f]{40}', sha)) and sha == head,
         'qualification_source_invalid')
    return dict(schema_version=1, action='ollama-capacity-bind-dev', host=HOST,
                environment='DEV', runtime_sha=sha, gateway_sha=GATEWAY_SHA,
                artifact_sha256=package, model_digest=MODEL_DIGEST,
                request_id='todo39-native-recovery-qualification-v1',
                correlation_id='todo39-recovery-'+run,
                idempotency_key=canonical_digest([REPO,sha,'todo39-native-recovery-qualification-v1']))


def native_root_ports():
    # These are the complete, existing Runtime Windows modules in the exact
    # admitted checkout, not the extracted fixture implementation.
    import register_reqsys_dev_owner_actions as registry
    from provision_ollama_private_root import (ROOT_NAME, directory_id, present,
        snapshot_shared, verify_marker)
    from reqsys_ollama_gateway.windows_reservation import (MARKER, WindowsReservation,
        WindowsStateError, verified_guard, verified_creation_parent)
    import ollama_cpu_pilot as pilot
    registry.require_owner()
    parent = Path(os.environ['LOCALAPPDATA']) / 'ReqSys'
    root, shared = parent / ROOT_NAME, parent / 'CommandGateway'
    source = SCRIPTS / 'desktop_gitlab_capacity_claim.py'
    guard, parent_guard = verified_guard(source), verified_creation_parent(source)
    private = registry.WindowsPrivateFiles()

    def snapshot():
        registry.require_owner()
        configured = os.environ.get('REQSYS_OLLAMA_ADMISSION_STATE_DIR', '')
        need(not configured or os.path.normcase(os.path.abspath(configured)) ==
             os.path.normcase(os.path.abspath(root)), 'qualification_root_conflict')
        with parent_guard(parent) as authority:
            need(authority is None, 'qualification_parent_authority')
            before = snapshot_shared(shared, private)
            need(not present(shared / MARKER), 'qualification_legacy_reservation')
            with guard(root):
                private.check(root)
                ident = directory_id(root)
                verify_marker(root / ('ollama-win-qual-' + QUALIFIED_RUN), private, guard)
                need(directory_id(root) == ident, 'qualification_root_changed')
            need(snapshot_shared(shared, private) == before, 'qualification_shared_changed')
        # An existing live-root marker is not removed, consumed or bypassed.
        # Exclusivity will still be enforced by WindowsReservation on any use.
        return ident, before

    return snapshot, lambda: WindowsReservation(root, guard), pilot.installed_model, pilot.running_observation, WindowsStateError, lambda: present(root / MARKER)


def qualify(request, phase, native):
    snapshot, reserve, model, observe, error, marker = native
    counts = {'reserve':0,'model':0,'observe':0}
    def counted(name, func):
        def call(*args):
            counts[name] += 1
            return func(*args)
        return call
    initial = snapshot()
    ports = NativeRecoveryPorts(request=RecoveryRequest.parse(request), snapshot=snapshot,
        reservation=counted('reserve', reserve), installed_model=counted('model', model),
        observe=counted('observe', observe), reservation_error=error)
    need(ports.attest_root(), 'qualification_root_readback')
    # Same RecoveryActivation used by the Gateway, in an isolated state object.
    # Do not launch the actual Gateway or make the provider available to callers.
    state = SimpleNamespace(state=SimpleNamespace())
    first = ports.activate(state, request)
    provider = state.state.capacity_provider
    second = ports.activate(state, request)
    need(first['status'] == 'bound' and second['status'] == 'already_bound'
         and state.state.capacity_provider is provider and not first['resume_authorized']
         and not second['operational_acceptance'], 'qualification_replay_invalid')
    need(snapshot() == initial and ports.attest_root(), 'qualification_root_drift')
    need(counts == {'reserve':0,'model':0,'observe':0}, 'qualification_unexpected_effect')
    return dict(ok=True, phase=phase, source_sha=request['runtime_sha'],
                host=HOST, correlation_id=request['correlation_id'],
                package_sha256=request['artifact_sha256'],
                root_fingerprint=canonical_digest(initial), qualified_run=QUALIFIED_RUN,
                isolated_binding=True, replay_verified=True, live_marker_present=marker(),
                model_calls=0, reservation_calls=0, service_started=False,
                resume_authorized=False, operational_acceptance=False)


def main():
    try:
        phase = sys.argv[1] if len(sys.argv) == 2 else ''
        need(os.name == 'nt' and socket.gethostname().upper() == HOST, 'qualification_host_invalid')
        need(Path.cwd().resolve() == SCRIPTS.parent, 'qualification_worktree_invalid')
        head = subprocess.check_output(['git','rev-parse','HEAD'], text=True, timeout=10).strip()
        dirty = subprocess.check_output(['git','status','--porcelain','--untracked-files=no'], text=True, timeout=10)
        need(not dirty.strip(), 'qualification_worktree_dirty')
        request = request_for(phase, os.environ, socket.gethostname(), os.name, head, verify_package())
        result = qualify(request, phase, native_root_ports())
        print(json.dumps(result, sort_keys=True)); return 0
    except Exception as exc:
        # Never expose paths, ACLs, SIDs, raw exceptions or model identities.
        reason = str(exc) if type(exc) is QualificationBlocked else 'qualification_native_precondition_failed'
        print(json.dumps({'ok':False,'reason':reason,'resume_authorized':False},sort_keys=True)); return 2

if __name__ == '__main__':
    raise SystemExit(main())
