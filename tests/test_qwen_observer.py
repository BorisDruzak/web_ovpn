"""The Qwen probe must only publish a fresh, complete set of metrics."""

import json
import subprocess
from datetime import datetime, timezone

import pytest

from app import server_observer as observer


def sample():
    return dict(sampled_at=1_800_000_000, **dict.fromkeys(observer._QWEN_FLAGS, True),
                **dict.fromkeys(observer._QWEN_MEASUREMENTS, 0))


def collect(monkeypatch, payload):
    monkeypatch.setattr(observer.time, "time", lambda: 1_800_000_000)
    config = {"ssh_key": observer.OBSERVER_KEY_PATH, "tunnel_source": "192.0.2.1",
              "targets": [{"role": "qwen", "user": "reader", "host": "192.0.2.2",
                           "checks": [{"name": "qwen", "source": "target"}]}]}

    def run(command, **kwargs):
        assert command[-1] == "/usr/bin/cat /var/lib/qwen-watch/public.json"
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(payload))

    return observer.collect(config, run, datetime.now(timezone.utc))["targets"][0]


def test_qwen_healthy_and_degraded(monkeypatch):
    payload = sample()
    assert collect(monkeypatch, payload)["status"] == "ok"
    payload.update(gpu_temp_c=81, errors_15m=3, generation_ok=False, tokens_per_second=19.3)
    target = collect(monkeypatch, payload)
    checks = {item["name"]: item for item in target["checks"]}
    assert target["status"] == "critical"
    assert checks["gpu_temp_c"]["status"] == "warn"
    assert checks["generation_ok"]["status"] == checks["errors_15m"]["status"] == "critical"
    assert checks["tokens_per_second"]["observed"] == 19.3


@pytest.mark.parametrize("changes", [
    {"sampled_at": 1_799_999_819}, {"sampled_at": 1_800_000_031}, {"llama_active": 1},
    {"prompt": "private text"}, {"queue": True}, {"inflight": -1}, {"gpu_temp_c": float("nan")},
    {"generation_age_s": "private text"}, {"generated_tokens": 10**400},
])
def test_bad_qwen_snapshot_is_redacted(monkeypatch, changes):
    target = collect(monkeypatch, sample() | changes)
    assert target["status"] == "error"
    assert "private text" not in json.dumps(target)


def test_missing_metric_does_not_pass(monkeypatch):
    payload = sample()
    del payload["opensearch_ok"]
    assert collect(monkeypatch, payload)["status"] == "error"
