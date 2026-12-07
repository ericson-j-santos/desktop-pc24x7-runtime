"""Transport regression using actual loopback HTTP, never a real model."""
import importlib.util
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import pytest

P = Path(__file__).resolve().parents[1] / 'scripts/ollama_cpu_pilot.py'
spec = importlib.util.spec_from_file_location('pilot', P)
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)

@pytest.fixture
def endpoint(monkeypatch):
    seen = []
    mode = {'status': 200, 'delay': 0, 'body': {'ok': True}}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            seen.append(self.path)
            time.sleep(mode['delay'])
            data = json.dumps(mode['body']).encode()
            try:
                self.send_response(mode['status'])
                if mode['status'] == 302:
                    self.send_header('Location', '/api/other')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError): pass
        do_POST = do_GET
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    monkeypatch.setattr(pilot, 'BASE', f'http://127.0.0.1:{server.server_port}')
    yield mode, seen
    server.shutdown(); server.server_close(); th.join()

@pytest.mark.parametrize('status', [400, 404, 500, 503])
def test_http_status_is_not_unreachable(endpoint, status):
    mode, seen = endpoint
    mode.update(status=status, body={'error': 'DO_NOT_LEAK'})
    with pytest.raises(pilot.PilotBlocked, match=f'^ollama_generate_http_{status}$'):
        pilot.http_json('/api/generate', payload={'model': pilot.MODEL})
    assert seen == ['/api/generate']

def test_socket_timeout_is_distinct_and_not_retried(endpoint):
    mode, seen = endpoint
    mode['delay'] = .15
    with pytest.raises(pilot.PilotBlocked, match='^ollama_generate_timeout$'):
        pilot.http_json('/api/generate', payload={'model': pilot.MODEL}, timeout=.03)
    assert seen == ['/api/generate']

def test_http_success(endpoint):
    assert pilot.http_json('/api/tags') == {'ok': True}

def test_redirect_is_not_followed(endpoint):
    mode, seen = endpoint
    mode['status'] = 302
    with pytest.raises(pilot.PilotBlocked, match='^ollama_tags_http_302$'):
        pilot.http_json('/api/tags')
    assert seen == ['/api/tags']

def test_generation_still_requires_exact_model_and_digest(monkeypatch, capsys):
    digest = 'a' * 64
    calls = []
    def fake(path, *, payload=None, timeout=10):
        calls.append((path, timeout))
        if path == '/api/tags':
            return {'models': [{'name': pilot.MODEL, 'size': 4683087561, 'digest': digest, 'details': {'format': 'gguf'}}]}
        if path == '/api/ps':
            return {'models': [{'name': pilot.MODEL, 'digest': digest, 'context_length': 2048, 'size_vram': 0}]}
        assert payload['options']['num_predict'] == 32
        assert payload['options']['num_ctx'] == 2048
        return {'model': pilot.MODEL, 'done': True, 'response': json.dumps({'sentinel': pilot.SENTINEL}), 'eval_count': 8, 'eval_duration': 2_000_000_000, 'load_duration': 5_000_000_000}
    monkeypatch.setattr(pilot, 'http_json', fake)
    assert pilot.main(['--mode','smoke','--correlation-id','test']) == 0
    evidence = json.loads(capsys.readouterr().out)
    assert evidence['exact_response'] and evidence['local_loaded_digest_verified']
    assert evidence['generation_load_ms'] == 5000
    assert evidence['generation_timeout_seconds'] == 210
    assert calls == [('/api/tags',10),('/api/ps',10),('/api/generate',210),('/api/ps',10)]

def test_failure_keeps_sanitized_state_and_no_second_generation(monkeypatch, capsys):
    calls = []
    digest = 'b' * 64
    def fake(path, **kw):
        calls.append(path)
        if path == '/api/tags':
            return {'models':[{'name':pilot.MODEL,'size':4683087561,'digest':digest,'details':{'format':'gguf'}}]}
        if path == '/api/generate':
            raise pilot.PilotBlocked('ollama_generate_timeout')
        return {'models':[]}
    monkeypatch.setattr(pilot, 'http_json', fake)
    assert pilot.main(['--mode','smoke','--correlation-id','test']) == 3
    evidence = json.loads(capsys.readouterr().out)
    assert evidence['state'] == 'ollama_generate_timeout'
    assert evidence['model_loaded_before'] is False and evidence['model_loaded_after_failure'] is False
    assert calls == ['/api/tags','/api/ps','/api/generate','/api/ps']


def _retention_fixture(monkeypatch, *, after, delay=0):
    digest = 'a' * 64
    target = {'name': pilot.MODEL, 'digest': digest, 'context_length': 2048, 'size_vram': 0}
    other = {'name': 'PRIVATE_OTHER_MODEL', 'digest': 'b' * 64}
    generated = threading.Event()
    calls = []
    def http(path, *, payload=None, timeout=10):
        calls.append(path)
        if path == '/api/tags':
            return {'models': [{'name': pilot.MODEL, 'size': 4683087561, 'digest': digest, 'details': {'format':'gguf'}}]}
        if path == '/api/generate':
            assert payload['keep_alive'] == '5m'
            assert timeout == 210
            time.sleep(delay)
            generated.set()
            return {'model':pilot.MODEL,'done':True,'response':json.dumps({'sentinel':pilot.SENTINEL}), 'eval_count':8,'eval_duration':2_000_000_000}
        if path == '/api/ps':
            if not generated.is_set():
                return {'models':[target, other]}
            return {'models': after(target, other)}
        raise AssertionError(path)
    monkeypatch.setattr(pilot, 'http_json', http)
    return calls


@pytest.mark.parametrize('after,reason', [
    (lambda target,other: [], 'local_loaded_model_absent'),
    (lambda target,other: [other], 'local_loaded_model_absent'),
    (lambda target,other: [{**target,'digest':'b'*64}], 'local_loaded_digest_mismatch'),
    (lambda target,other: [target,{**target,'digest':'b'*64}], 'local_loaded_model_ambiguous'),
    (lambda target,other: [target,target], 'local_loaded_model_ambiguous'),
    (lambda target,other: [{**target,'context_length':1024}], 'context_not_verified'),
    (lambda target,other: [target,None], 'loaded_models_invalid'),
])
def test_retention_negative(monkeypatch,capsys,after,reason):
    calls = _retention_fixture(monkeypatch,after=after)
    assert pilot.main(['--mode','smoke','--correlation-id','retention-test']) == 3
    e = json.loads(capsys.readouterr().out)
    assert e['state'] == reason and e['exact_response'] is True
    assert not e.get('local_loaded_digest_verified',False)
    assert calls.count('/api/generate') == 1
    assert 'PRIVATE_OTHER_MODEL' not in json.dumps(e)


def test_retention_observes_concurrent_models_without_disabling_digest(monkeypatch,capsys):
    calls = _retention_fixture(monkeypatch, after=lambda target,other: [target,other],delay=2.2)
    assert pilot.main(['--mode','smoke','--correlation-id','retention-test']) == 0
    e = json.loads(capsys.readouterr().out)
    assert e['running_before']['other_count'] == 1
    assert e['running_during']['sample_count'] >= 1
    assert e['running_during']['exact_seen'] is True
    assert e['running_during']['other_model_seen'] is True
    assert e['running_during']['monitor_stopped'] is True
    assert e['running_after'] == {'named_count':1,'exact_count':1,'other_count':1}
    assert e['local_loaded_digest_verified'] is True
    assert calls.count('/api/generate') == 1
    assert 'PRIVATE_OTHER_MODEL' not in json.dumps(e)


@pytest.mark.parametrize('before', [None, [None], [{'name':pilot.MODEL,'digest':'b'*64}],
    [{'name':pilot.MODEL,'digest':'a'*64},{'name':pilot.MODEL,'digest':'b'*64}]])
def test_retention_rejects_unverified_running_identity_before_generation(monkeypatch,capsys,before):
    calls = []
    def http(path, **kw):
        calls.append(path)
        if path == '/api/tags':
            return {'models':[{'name':pilot.MODEL,'size':4683087561,'digest':'a'*64,'details':{'format':'gguf'}}]}
        if path == '/api/ps':
            return {'models':before}
        raise AssertionError('generation must be blocked')
    monkeypatch.setattr(pilot,'http_json',http)
    assert pilot.main(['--mode','smoke','--correlation-id','retention-test']) == 3
    assert json.loads(capsys.readouterr().out)['state'] == 'running_before_identity_unverified'
    assert calls == ['/api/tags','/api/ps']
