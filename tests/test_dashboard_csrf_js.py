"""Behavioural tests for the browser ``api()`` helpers (``#65`` L1).

The dashboard and Security Tests pages send every request through a small
``api()`` wrapper.  With ``operator_auth`` enabled, the server rejects any
mutating request that lacks ``X-CSRF-Token`` (``_enforce_operator_auth``), so
the wrapper must fetch the session token from ``/api/auth/status`` and attach
it.  These tests run the real wrapper source in Node with a stubbed ``fetch``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "ai_module" / "web"
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(NODE is None, reason="node không có trên máy")

# Each page keeps its fetch helpers at the top of the file, before any code
# that touches the DOM, so this prefix can run in a bare VM context.
PREFIX_END = {
    "app.js": "const deliveryMessages",
    "test.js": "function statusLabel",
}

HARNESS = textwrap.dedent(
    """
    const vm = require('vm');
    const fs = require('fs');
    const [file, marker, scenarioJson] = process.argv.slice(-3);
    const source = fs.readFileSync(file, 'utf8');
    const end = source.indexOf(marker);
    if (end < 0) throw new Error('marker not found');
    const scenario = JSON.parse(scenarioJson);
    const calls = [];
    let statusCalls = 0;
    let rejectNext = scenario.rejectFirstCsrf || false;
    async function fetch(path, options = {}) {
      const headers = Object.assign({}, options.headers || {});
      calls.push({path, method: options.method || 'GET', headers});
      const reply = (status, body) => ({ok: status < 400, status, json: async () => body});
      if (path === '/api/auth/status') {
        statusCalls += 1;
        if (!scenario.authEnabled) return reply(200, {enabled: false, authenticated: false});
        return reply(200, {enabled: true, authenticated: true, csrf_token: `tok-${statusCalls}`});
      }
      const method = String(options.method || 'GET').toUpperCase();
      if (scenario.authEnabled && method !== 'GET') {
        const sent = headers['X-CSRF-Token'];
        if (!sent || rejectNext) {
          rejectNext = false;
          return reply(403, {error: 'Thiếu X-CSRF-Token hợp lệ', code: 'csrf_invalid'});
        }
      }
      return reply(200, {ok: true});
    }
    const context = {fetch, document: {}, window: {}, console};
    vm.createContext(context);
    vm.runInContext(source.slice(0, end) + '\\n;globalThis.__api = api;', context);
    (async () => {
      let error = null;
      let result = null;
      try {
        result = await context.__api(scenario.path, scenario.options || {});
      } catch (exc) {
        error = {message: exc.message, code: exc.code || null, status: exc.status || null};
      }
      process.stdout.write(JSON.stringify({calls, result, error}));
    })();
    """
)


def run_api(page: str, scenario: dict) -> dict:
    completed = subprocess.run(
        [NODE, "-e", HARNESS, "--", str(WEB / page), PREFIX_END[page], json.dumps(scenario)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def request_calls(outcome: dict) -> list[dict]:
    return [call for call in outcome["calls"] if call["path"] != "/api/auth/status"]


@pytest.mark.parametrize("page", ["app.js", "test.js"])
def test_mutating_request_sends_csrf_token_when_auth_enabled(page):
    outcome = run_api(page, {
        "authEnabled": True,
        "path": "/api/jobs",
        "options": {"method": "POST", "body": "{}"},
    })

    assert outcome["error"] is None
    posts = request_calls(outcome)
    assert len(posts) == 1
    assert posts[0]["headers"].get("X-CSRF-Token") == "tok-1"
    assert posts[0]["headers"].get("Content-Type") == "application/json"


@pytest.mark.parametrize("page", ["app.js", "test.js"])
def test_rotated_csrf_token_is_refreshed_once_and_request_retried(page):
    outcome = run_api(page, {
        "authEnabled": True,
        "rejectFirstCsrf": True,
        "path": "/api/notifications/gmail/test",
        "options": {"method": "POST", "body": "{}"},
    })

    assert outcome["error"] is None
    posts = request_calls(outcome)
    assert [call["headers"].get("X-CSRF-Token") for call in posts] == ["tok-1", "tok-2"]


@pytest.mark.parametrize("page", ["app.js", "test.js"])
def test_get_requests_do_not_fetch_csrf_token(page):
    outcome = run_api(page, {"authEnabled": True, "path": "/api/jobs", "options": {}})

    assert outcome["error"] is None
    assert [call["path"] for call in outcome["calls"]] == ["/api/jobs"]
    assert "X-CSRF-Token" not in outcome["calls"][0]["headers"]


@pytest.mark.parametrize("page", ["app.js", "test.js"])
def test_auth_disabled_posts_without_token_and_checks_status_once(page):
    outcome = run_api(page, {
        "authEnabled": False,
        "path": "/api/jobs",
        "options": {"method": "POST", "body": "{}"},
    })

    assert outcome["error"] is None
    posts = request_calls(outcome)
    assert len(posts) == 1
    assert "X-CSRF-Token" not in posts[0]["headers"]


REFRESH_HARNESS = textwrap.dedent(
    """
    const vm = require('vm');
    const fs = require('fs');
    const [file, marker, casesJson] = process.argv.slice(-3);
    const source = fs.readFileSync(file, 'utf8');
    const context = {fetch: async () => ({}), document: {}, window: {}, console};
    vm.createContext(context);
    vm.runInContext(source.slice(0, source.indexOf(marker)) + '\\n;globalThis.__f = jobNeedsRefresh;', context);
    process.stdout.write(JSON.stringify(JSON.parse(casesJson).map(job => context.__f(job))));
    """
)


def test_open_job_keeps_refreshing_while_a_delivery_is_in_flight():
    """#65 L4: a finished job with a pending/sending delivery must keep polling."""
    cases = [
        {"status": "running", "deliveries": []},
        {"status": "pending"},
        {"status": "succeeded", "deliveries": [{"status": "pending"}]},
        {"status": "partial", "deliveries": [{"status": "sending"}]},
        {"status": "succeeded", "deliveries": [], "delivery": {"status": "sending"}},
        {"status": "succeeded", "deliveries": [{"status": "sent"}, {"status": "failed"}]},
        {"status": "succeeded", "deliveries": [{"status": "uncertain"}]},
        {"status": "failed", "deliveries": []},
    ]
    completed = subprocess.run(
        [NODE, "-e", REFRESH_HARNESS, "--", str(WEB / "app.js"), PREFIX_END["app.js"], json.dumps(cases)],
        capture_output=True, text=True, encoding="utf-8", timeout=30, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == [True, True, True, True, True, False, False, False]

    source = (WEB / "app.js").read_text(encoding="utf-8")
    tick = source[source.index("async function tick()"):]
    tick = tick[:tick.index("\n}\n")]
    assert "state.activeJobNeedsRefresh" in tick
    assert "state.activeJobNeedsRefresh = jobNeedsRefresh(job)" in source


MESSAGE_HARNESS = textwrap.dedent(
    """
    const vm = require('vm');
    const fs = require('fs');
    const [file, marker, casesJson] = process.argv.slice(-3);
    const source = fs.readFileSync(file, 'utf8');
    const context = {fetch: async () => ({}), document: {}, window: {}, console};
    vm.createContext(context);
    vm.runInContext(source.slice(0, source.indexOf(marker)) + '\\n;globalThis.__f = deliveryMessage;', context);
    process.stdout.write(JSON.stringify(JSON.parse(casesJson).map(err => context.__f(err, 'Gmail'))));
    """
)


def test_delivery_errors_from_auth_show_the_server_reason_not_connectivity():
    """#65 L6: a 403 forbidden_role must not be presented as a Gmail connectivity problem."""
    cases = [
        {"code": "forbidden_role", "status": 403, "message": "Role analyst không có quyền admin_settings"},
        {"code": "session_expired", "status": 401, "message": "Phiên đăng nhập đã hết hạn"},
        {"code": "gmail_auth_failed", "status": 422, "message": "Gmail test failed: gmail_auth_failed"},
        {"code": "http_error", "status": 500, "message": "HTTP 500"},
    ]
    completed = subprocess.run(
        [NODE, "-e", MESSAGE_HARNESS, "--", str(WEB / "app.js"), "// Compatibility markers retained", json.dumps(cases)],
        capture_output=True, text=True, encoding="utf-8", timeout=30, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    forbidden, expired, auth_failed, unknown = json.loads(completed.stdout)

    assert "Role analyst không có quyền admin_settings" in forbidden
    assert "connectivity" not in forbidden
    assert "Phiên đăng nhập đã hết hạn" in expired
    assert auth_failed.startswith("Gmail rejected the login")
    assert unknown == "Gmail delivery failed. Check configuration and connectivity, then retry."


LABEL_HARNESS = textwrap.dedent(
    """
    const vm = require('vm');
    const fs = require('fs');
    const [file, marker, casesJson] = process.argv.slice(-3);
    const source = fs.readFileSync(file, 'utf8');
    const context = {fetch: async () => ({}), document: {}, window: {}, console};
    vm.createContext(context);
    vm.runInContext(source.slice(0, source.indexOf(marker)) + '\\n;globalThis.__f = pendingDeliveryLabel;', context);
    process.stdout.write(JSON.stringify(JSON.parse(casesJson).map(job => context.__f(job))));
    """
)


def test_history_does_not_show_queued_for_jobs_that_will_never_send():
    """#65 L8: cancelled/failed/empty jobs with a channel were labelled 'queued' forever."""
    cases = [
        {"status": "pending", "delivery_channel": "gmail"},
        {"status": "running", "delivery_channel": "telegram"},
        {"status": "cancelled", "delivery_channel": "gmail"},
        {"status": "failed", "delivery_channel": "gmail"},
        {"status": "succeeded", "delivery_channel": "gmail"},
        {"status": "succeeded", "delivery_channel": "none"},
        {"status": "partial"},
    ]
    completed = subprocess.run(
        [NODE, "-e", LABEL_HARNESS, "--", str(WEB / "app.js"), PREFIX_END["app.js"], json.dumps(cases)],
        capture_output=True, text=True, encoding="utf-8", timeout=30, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == [
        "queued", "queued", "not sent", "not sent", "not sent", "—", "—",
    ]
    source = (WEB / "app.js").read_text(encoding="utf-8")
    assert "text(delivery, pendingDeliveryLabel(job))" in source


def test_telegram_test_button_uses_actionable_delivery_messages():
    """#65 L10: the Telegram test button printed error.message (raw code) instead of
    the mapped guidance used by Gmail and job delivery buttons."""
    source = (WEB / "app.js").read_text(encoding="utf-8")
    handler = source[source.index("'/api/notifications/telegram/test'"):]
    handler = handler[:handler.index("} finally {")]
    assert "deliveryMessage(error, 'Telegram')" in handler
    assert "telegram_chat_rejected:" in source


CONCURRENCY_AND_TRANSIENT_HARNESS = textwrap.dedent(
    """
    const vm = require('vm');
    const fs = require('fs');
    const [file, marker] = process.argv.slice(-2);
    const source = fs.readFileSync(file, 'utf8');
    let statusCalls = 0;
    const sentTokens = [];
    async function fetch(path, options = {}) {
      if (path === '/api/auth/status') {
        statusCalls += 1;
        if (statusCalls === 1) {
          throw new Error('temporary network error');
        }
        await new Promise(resolve => setTimeout(resolve, 10));
        return {ok: true, status: 200, json: async () => ({enabled: true, authenticated: true, csrf_token: 'tok-ok'})};
      }
      const headers = options.headers || {};
      sentTokens.push(headers['X-CSRF-Token'] || null);
      if (!headers['X-CSRF-Token']) {
        return {ok: false, status: 403, json: async () => ({error: 'missing csrf', code: 'csrf_invalid'})};
      }
      return {ok: true, status: 200, json: async () => ({ok: true})};
    }
    const context = {fetch, document: {}, window: {}, console, setTimeout};
    vm.createContext(context);
    vm.runInContext(source.slice(0, source.indexOf(marker)) + '\\n;globalThis.__api = api; globalThis.__load = loadCsrfToken;', context);
    (async () => {
      // Transient failure must not permanently mark csrfState.checked = true.
      const first = await context.__load();
      // Subsequent concurrent calls must share one in-flight /api/auth/status fetch.
      const [t1, t2] = await Promise.all([context.__load(), context.__load()]);
      await context.__api('/api/jobs', {method: 'POST', body: '{}'});
      process.stdout.write(JSON.stringify({first, t1, t2, statusCalls, sentTokens}));
    })();
    """
)


@pytest.mark.parametrize("page", ["app.js", "test.js"])
def test_csrf_loader_shares_inflight_request_and_retries_after_transient_error(page):
    completed = subprocess.run(
        [NODE, "-e", CONCURRENCY_AND_TRANSIENT_HARNESS, "--", str(WEB / page), PREFIX_END[page]],
        capture_output=True, text=True, encoding="utf-8", timeout=30, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["first"] is None
    assert result["t1"] == "tok-ok"
    assert result["t2"] == "tok-ok"
    # Call 1 failed transiently; calls 2 and 3 shared a single fetch; api() reused the cached token.
    assert result["statusCalls"] == 2
    assert result["sentTokens"] == ["tok-ok"]
