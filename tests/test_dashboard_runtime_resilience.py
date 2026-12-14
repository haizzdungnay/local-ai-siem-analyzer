"""#49: dashboard runtime threads must survive transient SQLite lock errors.

Before the fix, one ``sqlite3.OperationalError: database is locked`` raised by
``claim_next_job()``/``claim_next_delivery()`` killed the thread for good and
every later job stayed ``pending`` with no visible error.
"""
import logging
import sqlite3
import threading
import time

import dashboard
import dashboard_store
import dashboard_worker
from dashboard_store import DashboardStore


RUNTIME_CFG = {"dashboard": {}, "wazuh_indexer": {}, "ollama": {}}
WINDOW = ("2026-07-30T11:00:00.000Z", "2026-07-30T12:00:00.000Z")


def _app_cfg(tmp_path):
    return {
        "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5:3b", "timeout": 5},
        "wazuh_indexer": {
            "host": "siem.invalid", "port": 9200, "protocol": "https",
            "user": "reader", "password": "secret", "verify_ssl": False,
        },
        "extractor": {"fields": ["rule.id", "full_log"]},
        "rag": {"enabled": False},
        "notifications": {
            "telegram": {"env_file": "telegram.test-missing.env"},
            "gmail": {"env_file": "gmail.test-missing.env"},
        },
        "dashboard": {
            "host": "127.0.0.1", "port": 8765,
            "database_path": str(tmp_path / "dashboard.db"),
            "allowed_models": ["qwen2.5:3b", "qwen2.5:7b"],
        },
    }


def _flaky(real, runtime=None, *, failures=1, stop_after=None):
    """Raise 'database is locked' for the first calls, then delegate."""
    calls = {"n": 0}

    def wrapper(*args, **kwargs):
        calls["n"] += 1
        if stop_after is not None and calls["n"] >= stop_after:
            runtime.stop_event.set()
        if calls["n"] <= failures:
            raise sqlite3.OperationalError("database is locked")
        return real(*args, **kwargs)

    return wrapper, calls


def _run_until_stopped(target, timeout=5):
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    return thread


def test_worker_loop_survives_transient_database_locked(tmp_path, monkeypatch):
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job("manual_window", *WINDOW, "qwen2.5:7b", "dashboard-v1")
    runtime = dashboard_worker.DashboardRuntime(store, RUNTIME_CFG, object(), poll_seconds=0.01)
    flaky_claim, calls = _flaky(store.claim_next_job)
    monkeypatch.setattr(store, "claim_next_job", flaky_claim)
    processed = []

    def run_job(job):
        processed.append(job["id"])
        runtime.stop_event.set()

    monkeypatch.setattr(runtime, "_run_job", run_job)

    thread = _run_until_stopped(runtime._worker_loop)

    assert not thread.is_alive()
    assert processed == [job_id]
    assert calls["n"] == 2
    worker = runtime.health()["loops"]["worker"]
    assert worker["total_errors"] == 1
    assert worker["last_error_code"] == "sqlite_busy"
    assert worker["last_error_at"]
    assert worker["consecutive_errors"] == 0
    assert worker["last_claim_at"]


def test_delivery_loop_survives_transient_database_locked(tmp_path, monkeypatch):
    store = DashboardStore(tmp_path / "dashboard.db")
    job_id = store.create_job(
        "manual_window", *WINDOW, "qwen2.5:7b", "dashboard-v1", delivery_channel="telegram",
    )
    store.save_result(job_id, "window", "window", {"summary": "Safe", "severity": "low"})
    store.complete_job(job_id, "succeeded")
    queued = store.enqueue_delivery(job_id, "telegram")
    runtime = dashboard_worker.DashboardRuntime(store, RUNTIME_CFG, object(), poll_seconds=0.01)
    flaky_claim, _calls = _flaky(store.claim_next_delivery, failures=2)
    monkeypatch.setattr(store, "claim_next_delivery", flaky_claim)
    delivered = []

    def run_delivery(delivery):
        delivered.append(delivery["id"])
        runtime.stop_event.set()

    monkeypatch.setattr(runtime, "_run_delivery", run_delivery)

    thread = _run_until_stopped(runtime._delivery_loop)

    assert not thread.is_alive()
    assert delivered == [queued["id"]]
    delivery = runtime.health()["loops"]["delivery"]
    assert delivery["total_errors"] == 2
    assert delivery["consecutive_errors"] == 0
    assert delivery["last_error_code"] == "sqlite_busy"


def test_scheduler_loop_survives_store_error(tmp_path, monkeypatch):
    store = DashboardStore(tmp_path / "dashboard.db")
    runtime = dashboard_worker.DashboardRuntime(store, RUNTIME_CFG, object(), poll_seconds=0.01)
    flaky_schedule, calls = _flaky(store.get_schedule, runtime, stop_after=3)
    monkeypatch.setattr(store, "get_schedule", flaky_schedule)

    thread = _run_until_stopped(runtime._scheduler_loop)

    assert not thread.is_alive()
    assert calls["n"] >= 3
    scheduler = runtime.health()["loops"]["scheduler"]
    assert scheduler["total_errors"] == 1
    assert scheduler["consecutive_errors"] == 0


def test_scheduler_retries_locked_create_job_without_blocking_schedule(tmp_path, monkeypatch):
    store = DashboardStore(tmp_path / "dashboard.db")
    store.configure_schedule(
        enabled=True, interval_seconds=300, model="qwen2.5:7b",
        next_window_start="2026-07-30T11:00:00.000Z", ingest_delay_seconds=0,
    )
    runtime = dashboard_worker.DashboardRuntime(store, RUNTIME_CFG, object(), poll_seconds=0.01)
    flaky_create, calls = _flaky(store.create_job, runtime, stop_after=2)
    monkeypatch.setattr(store, "create_job", flaky_create)

    thread = _run_until_stopped(runtime._scheduler_loop)

    assert not thread.is_alive()
    assert calls["n"] == 2
    schedule = store.get_schedule()
    assert schedule["state"] == "active"
    assert schedule["error"] == ""
    jobs = store.list_jobs(10)
    assert [job["job_type"] for job in jobs] == ["scheduled_window"]


def test_worker_loop_fails_job_and_continues_when_run_job_raises(tmp_path, monkeypatch):
    store = DashboardStore(tmp_path / "dashboard.db")
    first = store.create_job("manual_window", *WINDOW, "qwen2.5:7b", "dashboard-v1")
    second = store.create_job("manual_window", *WINDOW, "qwen2.5:7b", "dashboard-v1")
    runtime = dashboard_worker.DashboardRuntime(store, RUNTIME_CFG, object(), poll_seconds=0.01)
    seen = []

    def run_job(job):
        seen.append(job["id"])
        if len(seen) == 1:
            # e.g. complete_job() inside _run_job's own error path hit a lock
            raise sqlite3.OperationalError("database is locked")
        store.complete_job(job["id"], "succeeded")
        runtime.stop_event.set()

    monkeypatch.setattr(runtime, "_run_job", run_job)

    thread = _run_until_stopped(runtime._worker_loop)

    assert not thread.is_alive()
    assert seen == [first, second]
    failed = store.get_job(first)
    assert failed["status"] == "failed"
    assert failed["error"] == "Worker internal error: OperationalError"
    assert store.get_job(second)["status"] == "succeeded"


def test_runtime_health_reports_started_threads(tmp_path):
    store = DashboardStore(tmp_path / "dashboard.db")
    runtime = dashboard_worker.DashboardRuntime(store, RUNTIME_CFG, object(), poll_seconds=0.01)
    assert runtime.health()["status"] == "stopped"

    runtime.start()
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            health = runtime.health()
            if all(loop["last_poll_at"] for loop in health["loops"].values()):
                break
            time.sleep(0.02)
        assert health["status"] == "ok"
        assert all(loop["alive"] for loop in health["loops"].values())
    finally:
        runtime.stop()
    assert runtime.health()["status"] == "stopped"


def test_runtime_health_endpoint_requires_no_runtime_start(tmp_path):
    app = dashboard.create_app(cfg=_app_cfg(tmp_path), start_runtime=False)
    with app.test_client().get("/api/runtime/health") as response:
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        body = response.get_json()
    assert body["status"] == "stopped"
    assert set(body["loops"]) == {"worker", "scheduler", "delivery"}
    assert body["loops"]["worker"]["alive"] is False


def test_slow_write_transaction_logs_holder(tmp_path, monkeypatch, caplog):
    store = DashboardStore(tmp_path / "dashboard.db")

    def hold_write_lock_for_test():
        with store.transaction() as connection:
            connection.execute("SELECT 1")

    with caplog.at_level(logging.WARNING, logger="dashboard_store"):
        hold_write_lock_for_test()
    assert not [r for r in caplog.records if "write transaction" in r.getMessage()]

    monkeypatch.setattr(dashboard_store, "SLOW_TRANSACTION_WARN_SECONDS", 0.0)
    with caplog.at_level(logging.WARNING, logger="dashboard_store"):
        hold_write_lock_for_test()
    messages = [r.getMessage() for r in caplog.records if "write transaction" in r.getMessage()]
    assert messages and "hold_write_lock_for_test" in messages[-1]
