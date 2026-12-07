#!/usr/bin/env python3
"""Read-only local Ollama inventory and bounded Qwen 7B CPU-first smoke.

No model pulls, network fallback, repository edits, shell or secrets.
The caller must use the governed session and Command Gateway on a host.
"""
from __future__ import annotations

import argparse
import json
import os
import time
import threading
import re
import urllib.error
import urllib.request
from typing import Any

MODEL = "qwen2.5-coder:7b"
SENTINEL = "OLLAMA_CPU_PILOT_OK"
BASE = "http://127.0.0.1:11434"
MAX_RESPONSE_BYTES = 131072
CONTEXT_TOKENS = 2048
GENERATION_TIMEOUT_SECONDS = 210
MODEL_KEEP_ALIVE = "5m"


class PilotBlocked(RuntimeError):
    """Sanitized, stable reason code only."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def memory_snapshot() -> dict[str, int | None]:
    """Observe RAM without external commands, secrets or system changes."""
    result = {"physical_total_bytes": None, "physical_available_bytes": None}
    if os.name != "nt":
        return result
    try:
        import ctypes
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
                (name, ctypes.c_uint64) for name in (
                    "total_phys", "avail_phys", "total_page", "avail_page",
                    "total_virtual", "avail_virtual", "avail_extended_virtual")]
        state = MemoryStatus()
        state.length = ctypes.sizeof(state)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)):
            result.update(physical_total_bytes=int(state.total_phys),
                          physical_available_bytes=int(state.avail_phys))
    except (AttributeError, OSError, ValueError):
        pass
    return result


def running_observation(model: dict[str, Any], *, timeout: int = 10) -> dict[str, Any]:
    """Sanitized scheduler observation; do not expose unrelated model names."""
    try:
        items = http_json("/api/ps", timeout=timeout).get("models")
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            return {"state": "invalid", "other_count": None, "exact_count": None}
        named = [item for item in items if item.get("name") == MODEL]
        exact = [item for item in named if item.get("digest") == model["digest"]]
        state = ("exact" if len(exact) == len(named) == 1 else
                 "ambiguous" if len(named) > 1 else
                 "digest_mismatch" if named else "absent")
        return {"state": state, "other_count": len(items) - len(named),
                "exact_count": len(exact)}
    except PilotBlocked as exc:
        return {"state": str(exc), "other_count": None, "exact_count": None}


def loaded_observation(model: dict[str, Any]) -> bool | None:
    observation = running_observation(model)
    return (True if observation["state"] == "exact" else False
            if observation["state"] in {"absent", "digest_mismatch", "ambiguous"} else None)


class RunningMonitor:
    """Bounded, read-only samples concurrent with a single generation."""
    def __init__(self, model: dict[str, Any]):
        self.model = model
        self.stop = threading.Event()
        self.samples: list[dict[str, Any]] = []
        self.thread = threading.Thread(target=self._observe, daemon=True)

    def _observe(self):
        while not self.stop.wait(2) and len(self.samples) < 110:
            self.samples.append(running_observation(self.model, timeout=2))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=3)

    def summary(self):
        rows = list(self.samples)
        return {"sample_count": len(rows),
                "exact_seen": any(x["state"] == "exact" for x in rows),
                "other_model_seen": any((x["other_count"] or 0) > 0 for x in rows),
                "states": sorted({x["state"] for x in rows}),
                "monitor_stopped": not self.thread.is_alive()}


def http_json(path: str, *, payload: dict[str, Any] | None = None, timeout: int = 10) -> dict[str, Any]:
    if path not in {"/api/tags", "/api/generate", "/api/ps"}:
        raise PilotBlocked("endpoint_not_allowed")
    data = None if payload is None else json.dumps(payload, ensure_ascii=True).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method="GET" if data is None else "POST")
    # Ignore proxy environment even if the host has HTTP(S)_PROXY configured.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    stage = path.rsplit("/", 1)[-1]
    try:
        with opener.open(req, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise PilotBlocked(f"ollama_{stage}_http_{exc.code}") from None
    except TimeoutError:
        raise PilotBlocked(f"ollama_{stage}_timeout") from None
    except urllib.error.URLError as exc:
        reason = "timeout" if isinstance(exc.reason, TimeoutError) else "unreachable"
        raise PilotBlocked(f"ollama_{stage}_{reason}") from None
    except OSError:
        raise PilotBlocked(f"ollama_{stage}_transport_error") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise PilotBlocked("response_too_large")
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, TypeError):
        raise PilotBlocked("invalid_json") from None
    if not isinstance(decoded, dict):
        raise PilotBlocked("invalid_response_schema")
    return decoded


def installed_model() -> dict[str, Any] | None:
    models = http_json("/api/tags").get("models")
    if not isinstance(models, list):
        raise PilotBlocked("inventory_invalid")
    found = [item for item in models if isinstance(item, dict) and item.get("name") == MODEL]
    if not found:
        return None
    if len(found) != 1:
        raise PilotBlocked("inventory_ambiguous")
    item = found[0]
    size, digest, details = item.get("size"), item.get("digest"), item.get("details")
    if (type(size) is not int or size <= 0 or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or not isinstance(details, dict) or details.get("format") != "gguf"):
        raise PilotBlocked("local_weights_not_verified")
    return {"name": MODEL, "size_bytes": size, "digest": digest}


def smoke(model: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    monitor = RunningMonitor(model)
    try:
        with monitor:
            generated = http_json(
                "/api/generate",
                payload={
                    "model": MODEL,
                    "prompt": (
                        f"Retorne SOMENTE um objeto JSON com a chave sentinel e o valor {SENTINEL}. "
                        "Sem outras chaves, frases ou Markdown."
                    ),
                    "format": {
                        "type": "object",
                        "properties": {"sentinel": {"type": "string", "enum": [SENTINEL]}},
                        "required": ["sentinel"],
                        "additionalProperties": False,
                    },
                    "stream": False,
                    "keep_alive": MODEL_KEEP_ALIVE,
                    "options": {"temperature": 0, "seed": 42, "num_ctx": CONTEXT_TOKENS, "num_predict": 32},
                },
                timeout=GENERATION_TIMEOUT_SECONDS,
            )
    finally:
        evidence["running_during"] = monitor.summary()
    if not evidence["running_during"]["monitor_stopped"]:
        raise PilotBlocked("running_monitor_not_stopped")
    if generated.get("model") != MODEL:
        raise PilotBlocked("model_identity_mismatch")
    if generated.get("done") is not True:
        raise PilotBlocked("generation_incomplete")
    raw_response = generated.get("response")
    if not isinstance(raw_response, str) or len(raw_response) > 2048:
        raise PilotBlocked("response_schema_invalid")
    try:
        parsed_response = json.loads(raw_response)
    except ValueError:
        raise PilotBlocked("response_json_invalid") from None
    if (type(parsed_response) is not dict
            or set(parsed_response) != {"sentinel"}
            or parsed_response["sentinel"] != SENTINEL):
        raise PilotBlocked("response_contract_mismatch")
    evidence["exact_response"] = True
    loaded = http_json("/api/ps").get("models")
    if not isinstance(loaded, list):
        raise PilotBlocked("loaded_models_invalid")
    if not all(isinstance(item, dict) for item in loaded):
        raise PilotBlocked("loaded_models_invalid")
    named = [item for item in loaded if item.get("name") == MODEL]
    active = [item for item in named if item.get("digest") == model["digest"]]
    evidence["running_after"] = {"named_count": len(named), "exact_count": len(active),
                                 "other_count": len(loaded) - len(named)}
    if not named:
        raise PilotBlocked("local_loaded_model_absent")
    if len(named) != 1:
        raise PilotBlocked("local_loaded_model_ambiguous")
    if len(active) != 1:
        raise PilotBlocked("local_loaded_digest_mismatch")
    context = active[0].get("context_length")
    if type(context) is not int or context < CONTEXT_TOKENS:
        raise PilotBlocked("context_not_verified")
    tokens, duration = generated.get("eval_count"), generated.get("eval_duration")
    if type(tokens) is not int or tokens <= 0 or type(duration) is not int or duration <= 0:
        raise PilotBlocked("inference_metrics_missing")
    vram_bytes = active[0].get("size_vram")
    load_duration = generated.get("load_duration")
    return {
        "generation_load_ms": round(load_duration / 1_000_000) if type(load_duration) is int and load_duration >= 0 else None,
        "tokens_generated": tokens,
        "tokens_per_second": round(tokens * 1_000_000_000 / duration, 2),
        "observed_context": context,
        "vram_bytes": vram_bytes if type(vram_bytes) is int and vram_bytes >= 0 else None,
        "exact_response": True,
        "local_loaded_digest_verified": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("inventory", "smoke"), required=True)
    parser.add_argument("--correlation-id", required=True)
    args = parser.parse_args(argv)
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", args.correlation_id) is None:
        raise SystemExit("invalid_correlation_id")
    evidence: dict[str, Any] = {
        "mode": args.mode,
        "model": MODEL,
        "correlation_id": args.correlation_id,
        "ollama_endpoint": BASE,
        "model_pull_performed": False,
        "cloud_fallback_configured": False,
        "production_touched": False,
    }
    try:
        model = installed_model()
        if model is None:
            evidence.update(state="model_not_installed", ok=False)
            print(json.dumps(evidence, sort_keys=True))
            return 2
        evidence.update(
            model_digest_prefix=model["digest"][:12],
            model_size_bytes=model["size_bytes"],
        )
        if args.mode == "inventory":
            evidence.update(state="installed_weights_verified_inference_not_tested", ok=True)
        else:
            before = running_observation(model)
            evidence.update(generation_timeout_seconds=GENERATION_TIMEOUT_SECONDS,
                            keep_alive=MODEL_KEEP_ALIVE,
                            memory_before=memory_snapshot(),
                            running_before=before,
                            model_loaded_before=(True if before["state"] == "exact" else False
                                if before["state"] in {"absent", "ambiguous", "digest_mismatch"} else None))
            if before["state"] not in {"exact", "absent"}:
                raise PilotBlocked("running_before_identity_unverified")
            started = time.monotonic()
            try:
                evidence.update(smoke(model, evidence))
            except PilotBlocked:
                evidence["model_loaded_after_failure"] = loaded_observation(model)
                raise
            finally:
                evidence.update(smoke_elapsed_ms=round((time.monotonic() - started) * 1000),
                                memory_after=memory_snapshot())
            evidence.update(state="smoke_validated", ok=True)
    except PilotBlocked as exc:
        evidence.update(state=str(exc), ok=False)
    print(json.dumps(evidence, sort_keys=True))
    return 0 if evidence["ok"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
