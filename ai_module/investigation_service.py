"""Read-only Wazuh Indexer (:9200) investigation tools, query budget, receipts, and evaluator (R1.1 / #14)."""
from __future__ import annotations

import copy
import hashlib
import inspect
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import requests

from dashboard_time import format_utc, parse_utc
from reader import (
    ALERT_INDEX_PATTERN,
    IndexerSearchError,
    _exact_total,
    _indexer_json,
    _parse_search_response,
    _validate_search_completeness,
    fetch_alert_document,
    validate_time_range,
)


INVESTIGATION_POLICY_VERSION = "investigation-readonly-v1"
DEFAULT_MAX_QUERIES = 6
HARD_MAX_QUERIES = 12
DEFAULT_QUERY_TIMEOUT_SECONDS = 30
HARD_MAX_TIMEOUT_SECONDS = 30
DEFAULT_MAX_RESULTS_PER_QUERY = 200
HARD_MAX_RESULTS_PER_QUERY = 500
DEFAULT_REQUEST_TTL_SECONDS = 600
MAX_SCOPE_SPAN = timedelta(days=30)
MIN_HISTORICAL_PAIR_SPAN = timedelta(days=29)

SSH_FAILURE_RULE_IDS = ("5710", "5712", "5716", "5760", "5763", "5503", "5551", "40111")
SSH_SUCCESS_RULE_IDS = ("5715", "40112")
POST_LOGIN_RULE_IDS = ("5402", "5403", "5901", "5902", "2961", "550", "553", "554", "5501", "5502")

_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_ALERT_INDEX_RE = re.compile(r"^wazuh-alerts-[A-Za-z0-9._-]+$")
_DOCUMENT_ID_RE = re.compile(r"^[A-Za-z0-9._=-]{1,128}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

_COMMON_RECORD_ALLOWLIST = (
    "timestamp",
    "rule.id",
    "rule.level",
    "rule.description",
    "agent.id",
    "agent.name",
    "data.srcip",
    "data.dstuser",
    "data.srcuser",
    "data.command",
    "syscheck.path",
    "full_log",
)

REQUEST_STATUSES = frozenset({
    "requested",
    "investigating",
    "needs_evidence",
    "completed",
    "expired",
    "cancelled",
})


class InvestigationError(ValueError):
    """Typed investigation failure that preserves a client-safe error code."""

    def __init__(self, code: str, message: str):
        self.code = str(code)
        super().__init__(str(message))


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _canonical_sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _clean_text(value: Any, max_len: int = 160) -> str:
    if value is None:
        return ""
    cleaned = _CONTROL_RE.sub(" ", str(value)).strip()
    return cleaned[:max_len]


def _validate_positive_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise InvestigationError("invalid_parameters", f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _validate_ipv4(value: Any, name: str = "source_ip") -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise InvestigationError("invalid_parameters", f"{name} must be a valid IPv4 address")
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as exc:
        raise InvestigationError("invalid_parameters", f"{name} must be a valid IPv4 address") from exc
    if parsed.version != 4:
        raise InvestigationError("invalid_parameters", f"{name} must be a valid IPv4 address")
    return str(parsed)


def _validate_regex_token(value: Any, pattern: re.Pattern[str], name: str, code: str = "invalid_parameters") -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvestigationError(code, f"{name} contains disallowed characters or invalid length")
    return value


def _validate_document_id(value: Any) -> str:
    doc_id = _validate_regex_token(value, _DOCUMENT_ID_RE, "document_id")
    if doc_id in {".", ".."} or ".." in doc_id:
        raise InvestigationError("invalid_parameters", "document_id cannot contain path traversal segments")
    return doc_id


def _sanitize_error_message(exc: Exception, cfg: dict | None = None) -> str:
    text = _CONTROL_RE.sub(" ", str(exc)).strip()
    if cfg:
        for section in ("wazuh_indexer", "wazuh"):
            sub = cfg.get(section) or {}
            if isinstance(sub, dict):
                for key in ("host", "user", "password"):
                    val = sub.get(key)
                    if isinstance(val, str) and len(val) >= 4 and val not in {"localhost", "127.0.0.1", "CHANGE_ME"}:
                        text = text.replace(val, "<REDACTED>")
    text = _IPV4_RE.sub("<IP>", text)
    return text[:240]


def _readonly_indexer_cfg(cfg: dict, timeout_seconds: float) -> dict:
    """Return a copy of config restricted strictly to Indexer read settings (no Manager API)."""
    if not isinstance(cfg, dict) or not isinstance(cfg.get("wazuh_indexer"), dict):
        raise InvestigationError("invalid_parameters", "Missing wazuh_indexer configuration")
    idx = copy.deepcopy(cfg["wazuh_indexer"])
    configured_timeout = idx.get("timeout", DEFAULT_QUERY_TIMEOUT_SECONDS)
    if isinstance(configured_timeout, bool) or not isinstance(configured_timeout, (int, float)) or configured_timeout <= 0:
        configured_timeout = DEFAULT_QUERY_TIMEOUT_SECONDS
    idx["timeout"] = min(float(configured_timeout), float(timeout_seconds))
    return {"wazuh_indexer": idx}


@dataclass(frozen=True)
class InvestigationScope:
    """Immutable agent and time-range boundary enforced on every read-only tool call."""

    agent_id: str
    start_utc: datetime
    end_utc: datetime
    allowed_source_ips: tuple[str, ...] = ()
    allowed_usernames: tuple[str, ...] = ()
    retention_earliest_utc: datetime | None = None

    def __init__(
        self,
        *,
        agent_id: str,
        start_utc: str | datetime,
        end_utc: str | datetime,
        allowed_source_ips: tuple[str, ...] | list[str] = (),
        allowed_usernames: tuple[str, ...] | list[str] = (),
        retention_earliest_utc: str | datetime | None = None,
        now: datetime | None = None,
    ):
        clean_agent = _validate_regex_token(agent_id, _AGENT_ID_RE, "agent_id", code="scope_violation")
        try:
            s_utc, e_utc = validate_time_range(start_utc, end_utc, max_span=MAX_SCOPE_SPAN, now=now)
        except ValueError as exc:
            raise InvestigationError("scope_violation", str(exc)) from exc

        if isinstance(allowed_source_ips, (str, bytes)) or not isinstance(allowed_source_ips, (list, tuple)):
            raise InvestigationError("scope_violation", "allowed_source_ips must be a sequence of IPv4 strings")
        if isinstance(allowed_usernames, (str, bytes)) or not isinstance(allowed_usernames, (list, tuple)):
            raise InvestigationError("scope_violation", "allowed_usernames must be a sequence of usernames")

        ips: list[str] = []
        for ip_val in allowed_source_ips:
            norm_ip = _validate_ipv4(ip_val, "allowed_source_ips")
            if norm_ip not in ips:
                ips.append(norm_ip)

        users: list[str] = []
        for user_val in allowed_usernames:
            clean_user = _validate_regex_token(user_val, _USERNAME_RE, "allowed_usernames", code="scope_violation")
            if clean_user not in users:
                users.append(clean_user)

        retention_dt: datetime | None = None
        if retention_earliest_utc is not None:
            try:
                retention_dt = parse_utc(retention_earliest_utc, "retention_earliest_utc")
            except ValueError as exc:
                raise InvestigationError("scope_violation", str(exc)) from exc

        object.__setattr__(self, "agent_id", clean_agent)
        object.__setattr__(self, "start_utc", s_utc)
        object.__setattr__(self, "end_utc", e_utc)
        object.__setattr__(self, "allowed_source_ips", tuple(ips))
        object.__setattr__(self, "allowed_usernames", tuple(users))
        object.__setattr__(self, "retention_earliest_utc", retention_dt)

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "start_utc": format_utc(self.start_utc),
            "end_utc": format_utc(self.end_utc),
            "allowed_source_ips": list(self.allowed_source_ips),
            "allowed_usernames": list(self.allowed_usernames),
            "retention_earliest_utc": format_utc(self.retention_earliest_utc) if self.retention_earliest_utc else None,
        }


@dataclass
class InvestigationRequest:
    """Server-bound investigation context holding immutable scope, budget, deadline, and receipts."""

    scope: InvestigationScope
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    policy_version: str = INVESTIGATION_POLICY_VERSION
    max_queries: int = DEFAULT_MAX_QUERIES
    per_query_timeout_seconds: int = DEFAULT_QUERY_TIMEOUT_SECONDS
    max_results_per_query: int = DEFAULT_MAX_RESULTS_PER_QUERY
    deadline_utc: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(seconds=DEFAULT_REQUEST_TTL_SECONDS)
    )
    cancelled: bool = False
    queries_used: int = 0
    receipts: list[dict[str, Any]] = field(default_factory=list)
    status: str = "requested"

    def __post_init__(self) -> None:
        if not isinstance(self.scope, InvestigationScope):
            raise InvestigationError("scope_violation", "scope must be an InvestigationScope instance")
        self.request_id = _validate_regex_token(self.request_id, _REQUEST_ID_RE, "request_id")
        self.max_queries = _validate_positive_int(self.max_queries, "max_queries", 1, HARD_MAX_QUERIES)
        self.per_query_timeout_seconds = _validate_positive_int(
            self.per_query_timeout_seconds, "per_query_timeout_seconds", 1, HARD_MAX_TIMEOUT_SECONDS
        )
        self.max_results_per_query = _validate_positive_int(
            self.max_results_per_query, "max_results_per_query", 1, HARD_MAX_RESULTS_PER_QUERY
        )
        self.deadline_utc = parse_utc(self.deadline_utc, "deadline_utc")
        if self.status not in REQUEST_STATUSES:
            raise InvestigationError("invalid_parameters", "Invalid request status")

    def cancel(self) -> None:
        self.cancelled = True
        self.status = "cancelled"

    def is_expired(self, now: datetime | None = None) -> bool:
        current = parse_utc(now or datetime.now(timezone.utc), "now")
        return current >= self.deadline_utc

    def remaining_queries(self) -> int:
        return max(0, self.max_queries - self.queries_used)

    def has_receipt(self, receipt_id: str) -> bool:
        return any(item.get("receipt_id") == receipt_id for item in self.receipts)


@dataclass(frozen=True)
class ReadOnlyToolSpec:
    """Catalog entry for a pre-approved, read-only Indexer investigation tool."""

    tool_id: str
    version: str
    description: str
    input_schema: dict[str, Any]
    field_allowlist: tuple[str, ...]
    prepare_fn: Callable[..., dict[str, Any]]
    handler: Callable[..., dict[str, Any]]
    helper_fns: tuple[Callable[..., Any], ...] = ()
    capability: str = "read"
    schema_sha256: str = field(init=False)
    handler_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "schema_sha256", _canonical_sha256(self.input_schema))
        sources = "\n".join(inspect.getsource(fn) for fn in (self.prepare_fn, self.handler, *self.helper_fns))
        object.__setattr__(self, "handler_sha256", hashlib.sha256(sources.encode("utf-8")).hexdigest())

    def catalog_metadata(self) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "version": self.version,
            "capability": self.capability,
            "description": self.description,
            "inputSchema": copy.deepcopy(self.input_schema),
            "field_allowlist": list(self.field_allowlist),
            "schema_sha256": self.schema_sha256,
            "handler_sha256": self.handler_sha256,
            "policy_version": INVESTIGATION_POLICY_VERSION,
        }


def _nested_get(doc: dict[str, Any], dotted: str) -> Any:
    cur: Any = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _extract_untrusted_record(hit: dict[str, Any], allowlist: tuple[str, ...]) -> tuple[dict[str, Any], dict[str, Any]]:
    source = hit.get("_source") or {}
    index_name = str(hit.get("_index", ""))
    document_id = str(hit.get("_id", ""))
    record: dict[str, Any] = {}
    for field_name in allowlist:
        val = _nested_get(source, field_name)
        if val in (None, ""):
            continue
        limit = 500 if field_name == "full_log" else 160
        record[field_name] = _clean_text(val, max_len=limit)

    record_sha256 = _canonical_sha256({"_index": index_name, "_id": document_id, "fields": record})
    trusted_identity = {
        "index": index_name,
        "document_id": document_id,
        "timestamp": _clean_text(_nested_get(source, "timestamp"), 64),
        "rule_id": _clean_text(_nested_get(source, "rule.id"), 32),
        "record_sha256": record_sha256,
    }
    untrusted_entry = {
        "trust_level": "untrusted_log_data",
        "source_ref": {"index": index_name, "document_id": document_id},
        "fields": record,
    }
    return trusted_identity, untrusted_entry


def _validate_args_object(arguments: Any, schema: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise InvestigationError("invalid_parameters", "Tool arguments must be a JSON object")
    allowed_props = set((schema.get("properties") or {}).keys())
    unknown = set(arguments.keys()) - allowed_props
    if unknown:
        raise InvestigationError("invalid_parameters", f"Unsupported argument(s): {', '.join(sorted(unknown))}")
    for req_key in schema.get("required") or ():
        if req_key not in arguments or arguments[req_key] in (None, ""):
            raise InvestigationError("invalid_parameters", f"Missing required argument: {req_key}")
    return arguments


def _resolve_subwindow(scope: InvestigationScope, arguments: dict[str, Any]) -> tuple[datetime, datetime]:
    raw_start = arguments.get("start")
    raw_end = arguments.get("end")
    try:
        sub_start = parse_utc(raw_start, "start") if raw_start is not None else scope.start_utc
        sub_end = parse_utc(raw_end, "end") if raw_end is not None else scope.end_utc
    except ValueError as exc:
        raise InvestigationError("invalid_parameters", str(exc)) from exc
    if sub_start >= sub_end:
        raise InvestigationError("invalid_parameters", "start must be strictly before end")
    if sub_start < scope.start_utc or sub_end > scope.end_utc:
        raise InvestigationError(
            "scope_violation",
            "Requested time range exceeds immutable investigation scope",
        )
    return sub_start, sub_end


def _resolve_scoped_ip(scope: InvestigationScope, raw_ip: Any) -> str | None:
    if raw_ip is None:
        return None
    ip_str = _validate_ipv4(raw_ip, "source_ip")
    if scope.allowed_source_ips and ip_str not in scope.allowed_source_ips:
        raise InvestigationError("scope_violation", "source_ip is outside investigation scope allowlist")
    return ip_str


def _resolve_scoped_user(scope: InvestigationScope, raw_user: Any) -> str | None:
    if raw_user is None:
        return None
    user_str = _validate_regex_token(raw_user, _USERNAME_RE, "username")
    if scope.allowed_usernames and user_str not in scope.allowed_usernames:
        raise InvestigationError("scope_violation", "username is outside investigation scope allowlist")
    return user_str


def _build_ssh_search_dsl(
    *,
    agent_id: str,
    rule_ids: tuple[str, ...],
    start_utc: datetime,
    end_utc: datetime,
    source_ip: str | None,
    username: str | None,
    require_both_ip_and_user: bool,
    limit: int,
) -> dict[str, Any]:
    filters: list[dict[str, Any]] = [
        {"term": {"agent.id": agent_id}},
        {"terms": {"rule.id": list(rule_ids)}},
        {"range": {"timestamp": {"gte": format_utc(start_utc), "lt": format_utc(end_utc)}}},
    ]
    if require_both_ip_and_user:
        if not source_ip or not username:
            raise InvestigationError(
                "invalid_parameters",
                "Both source_ip and username are required when require_both_ip_and_user is true",
            )
        filters.append({"term": {"data.srcip": source_ip}})
        filters.append({"bool": {"should": [{"term": {"data.dstuser": username}}, {"term": {"data.srcuser": username}}], "minimum_should_match": 1}})
    elif source_ip or username:
        should_clauses: list[dict[str, Any]] = []
        if source_ip:
            should_clauses.append({"term": {"data.srcip": source_ip}})
        if username:
            should_clauses.append({"term": {"data.dstuser": username}})
            should_clauses.append({"term": {"data.srcuser": username}})
        filters.append({"bool": {"should": should_clauses, "minimum_should_match": 1}})

    return {
        "size": limit,
        "track_total_hits": True,
        "query": {"bool": {"filter": filters}},
        "sort": [{"timestamp": {"order": "asc"}}],
        "_source": {"includes": list(_COMMON_RECORD_ALLOWLIST)},
        "aggs": {
            "rules": {"terms": {"field": "rule.id", "size": 50}},
        },
    }


def _parse_search_to_evidence(
    body: Any,
    *,
    allowlist: tuple[str, ...],
    limit: int,
    retention_sufficient: bool,
) -> dict[str, Any]:
    _validate_search_completeness(body)
    hits, _ = _parse_search_response(body, require_identity=True)
    total_hits = _exact_total(body)
    expected_returned = min(total_hits, limit)
    if len(hits) < expected_returned:
        raise IndexerSearchError("Indexer search: incomplete_hits")

    rule_counts: dict[str, int] = {}
    aggs = body.get("aggregations")
    if isinstance(aggs, dict):
        rules_obj = aggs.get("rules")
        buckets = rules_obj.get("buckets") if isinstance(rules_obj, dict) else None
        if isinstance(buckets, list):
            for bucket in buckets:
                if isinstance(bucket, dict) and bucket.get("key") not in (None, ""):
                    cnt = bucket.get("doc_count")
                    if not isinstance(cnt, bool) and isinstance(cnt, int) and cnt >= 0:
                        rule_counts[str(bucket["key"])] = cnt

    capped_hits = hits[:limit]
    truncated = total_hits > len(capped_hits)
    trusted_identities: list[dict[str, Any]] = []
    untrusted_records: list[dict[str, Any]] = []
    for hit in capped_hits:
        ident, untrusted = _extract_untrusted_record(hit, allowlist)
        trusted_identities.append(ident)
        untrusted_records.append(untrusted)

    complete = (not truncated) and retention_sufficient
    if not retention_sufficient:
        reason = "retention_insufficient"
    elif truncated:
        reason = "result_cap_truncated"
    else:
        reason = "ok"

    return {
        "status": "complete" if complete else "partial",
        "coverage": {
            "total_hits": total_hits,
            "returned_hits": len(capped_hits),
            "truncated": truncated,
            "complete": complete,
            "retention_sufficient": retention_sufficient,
            "reason": reason,
        },
        "trusted_metadata": {
            "total_hits": total_hits,
            "returned_hits": len(capped_hits),
            "rule_counts": rule_counts,
            "identities": trusted_identities,
        },
        "untrusted_records": untrusted_records,
    }


def _prepare_query_ssh_failures(
    scope: InvestigationScope,
    arguments: dict[str, Any],
    *,
    max_limit: int,
) -> dict[str, Any]:
    sub_start, sub_end = _resolve_subwindow(scope, arguments)
    source_ip = _resolve_scoped_ip(scope, arguments.get("source_ip"))
    username = _resolve_scoped_user(scope, arguments.get("username"))
    if not source_ip and not username:
        raise InvestigationError("invalid_parameters", "At least one of source_ip or username is required")
    include_40112 = arguments.get("include_40112", False)
    if not isinstance(include_40112, bool):
        raise InvestigationError("invalid_parameters", "include_40112 must be a boolean")
    rule_ids = (*SSH_FAILURE_RULE_IDS, "40112") if include_40112 else SSH_FAILURE_RULE_IDS
    limit = _validate_positive_int(arguments.get("limit", max_limit), "limit", 1, max_limit)
    dsl = _build_ssh_search_dsl(
        agent_id=scope.agent_id,
        rule_ids=rule_ids,
        start_utc=sub_start,
        end_utc=sub_end,
        source_ip=source_ip,
        username=username,
        require_both_ip_and_user=False,
        limit=limit,
    )
    retention_ok = scope.retention_earliest_utc is None or scope.retention_earliest_utc <= sub_start
    return {
        "query_dsl": dsl,
        "subwindow": {"start": format_utc(sub_start), "end": format_utc(sub_end)},
        "limit": limit,
        "retention_sufficient": retention_ok,
        "effective_rule_ids": list(rule_ids),
    }


def _handle_query_ssh_failures(
    scope: InvestigationScope,
    prepared: dict[str, Any],
    *,
    cfg: dict[str, Any],
) -> dict[str, Any]:
    del scope
    body = _indexer_json(requests.post, cfg, f"/{ALERT_INDEX_PATTERN}/_search", json=prepared["query_dsl"])
    parsed = _parse_search_to_evidence(
        body,
        allowlist=_COMMON_RECORD_ALLOWLIST,
        limit=prepared["limit"],
        retention_sufficient=prepared["retention_sufficient"],
    )
    return {
        "query_dsl": prepared["query_dsl"],
        "subwindow": prepared["subwindow"],
        "effective_rule_ids": prepared["effective_rule_ids"],
        **parsed,
    }


def _prepare_query_ssh_successes(
    scope: InvestigationScope,
    arguments: dict[str, Any],
    *,
    max_limit: int,
) -> dict[str, Any]:
    sub_start, sub_end = _resolve_subwindow(scope, arguments)
    source_ip = _resolve_scoped_ip(scope, arguments.get("source_ip"))
    username = _resolve_scoped_user(scope, arguments.get("username"))
    require_both = arguments.get("require_both_ip_and_user", False)
    if not isinstance(require_both, bool):
        raise InvestigationError("invalid_parameters", "require_both_ip_and_user must be a boolean")
    if require_both and (not source_ip or not username):
        raise InvestigationError(
            "invalid_parameters",
            "Both source_ip and username are required when require_both_ip_and_user is true",
        )
    if not require_both and not source_ip and not username:
        raise InvestigationError("invalid_parameters", "At least one of source_ip or username is required")

    raw_rules = arguments.get("rule_ids")
    if raw_rules is None:
        # 30-day historical familiarity check (5715 V2 / 5760 V3) strictly checks 5715, not 40112 attack alerts.
        rule_ids = ("5715",) if require_both else SSH_SUCCESS_RULE_IDS
    else:
        if not isinstance(raw_rules, list) or not raw_rules or not all(
            isinstance(r, str) and r in SSH_SUCCESS_RULE_IDS for r in raw_rules
        ):
            raise InvestigationError(
                "invalid_parameters", f"rule_ids must be a non-empty subset of {SSH_SUCCESS_RULE_IDS}"
            )
        rule_ids = tuple(dict.fromkeys(raw_rules))

    limit = _validate_positive_int(arguments.get("limit", max_limit), "limit", 1, max_limit)
    dsl = _build_ssh_search_dsl(
        agent_id=scope.agent_id,
        rule_ids=rule_ids,
        start_utc=sub_start,
        end_utc=sub_end,
        source_ip=source_ip,
        username=username,
        require_both_ip_and_user=require_both,
        limit=limit,
    )
    retention_ok = scope.retention_earliest_utc is None or scope.retention_earliest_utc <= sub_start
    return {
        "query_dsl": dsl,
        "subwindow": {"start": format_utc(sub_start), "end": format_utc(sub_end)},
        "limit": limit,
        "retention_sufficient": retention_ok,
        "effective_rule_ids": list(rule_ids),
    }


def _handle_query_ssh_successes(
    scope: InvestigationScope,
    prepared: dict[str, Any],
    *,
    cfg: dict[str, Any],
) -> dict[str, Any]:
    del scope
    body = _indexer_json(requests.post, cfg, f"/{ALERT_INDEX_PATTERN}/_search", json=prepared["query_dsl"])
    parsed = _parse_search_to_evidence(
        body,
        allowlist=_COMMON_RECORD_ALLOWLIST,
        limit=prepared["limit"],
        retention_sufficient=prepared["retention_sufficient"],
    )
    return {
        "query_dsl": prepared["query_dsl"],
        "subwindow": prepared["subwindow"],
        "effective_rule_ids": prepared["effective_rule_ids"],
        **parsed,
    }


def _prepare_query_post_login_activity(
    scope: InvestigationScope,
    arguments: dict[str, Any],
    *,
    max_limit: int,
) -> dict[str, Any]:
    sub_start, sub_end = _resolve_subwindow(scope, arguments)
    limit = _validate_positive_int(arguments.get("limit", max_limit), "limit", 1, max_limit)
    # Match playbook 5715 V4 / 5760 V4: filter strictly by agent.id, rule.id, and timestamp.
    # Never filter FIM (550/553/554) or user-creation alerts by SSH username, which would drop them.
    dsl = _build_ssh_search_dsl(
        agent_id=scope.agent_id,
        rule_ids=POST_LOGIN_RULE_IDS,
        start_utc=sub_start,
        end_utc=sub_end,
        source_ip=None,
        username=None,
        require_both_ip_and_user=False,
        limit=limit,
    )
    retention_ok = scope.retention_earliest_utc is None or scope.retention_earliest_utc <= sub_start
    return {
        "query_dsl": dsl,
        "subwindow": {"start": format_utc(sub_start), "end": format_utc(sub_end)},
        "limit": limit,
        "retention_sufficient": retention_ok,
        "effective_rule_ids": list(POST_LOGIN_RULE_IDS),
    }


def _handle_query_post_login_activity(
    scope: InvestigationScope,
    prepared: dict[str, Any],
    *,
    cfg: dict[str, Any],
) -> dict[str, Any]:
    del scope
    body = _indexer_json(requests.post, cfg, f"/{ALERT_INDEX_PATTERN}/_search", json=prepared["query_dsl"])
    parsed = _parse_search_to_evidence(
        body,
        allowlist=_COMMON_RECORD_ALLOWLIST,
        limit=prepared["limit"],
        retention_sufficient=prepared["retention_sufficient"],
    )
    return {
        "query_dsl": prepared["query_dsl"],
        "subwindow": prepared["subwindow"],
        "effective_rule_ids": prepared["effective_rule_ids"],
        **parsed,
    }


def _prepare_get_alert_by_identity(
    scope: InvestigationScope,
    arguments: dict[str, Any],
    *,
    max_limit: int,
) -> dict[str, Any]:
    del max_limit
    index_name = _validate_regex_token(arguments.get("index_name"), _ALERT_INDEX_RE, "index_name")
    document_id = _validate_document_id(arguments.get("document_id"))
    return {
        "index_name": index_name,
        "document_id": document_id,
        "query_dsl": {"index": index_name, "document_id": document_id},
        "subwindow": {"start": format_utc(scope.start_utc), "end": format_utc(scope.end_utc)},
        "effective_rule_ids": [],
    }


def _handle_get_alert_by_identity(
    scope: InvestigationScope,
    prepared: dict[str, Any],
    *,
    cfg: dict[str, Any],
) -> dict[str, Any]:
    index_name = prepared["index_name"]
    document_id = prepared["document_id"]
    doc = fetch_alert_document(cfg, index_name, document_id)
    source = doc.get("_source") or {}
    doc_agent = _nested_get(source, "agent.id")
    if str(doc_agent or "") != scope.agent_id:
        raise InvestigationError("scope_violation", "Fetched alert belongs to a different agent outside scope")
    raw_ts = _nested_get(source, "timestamp")
    try:
        doc_ts = parse_utc(raw_ts, "alert.timestamp")
    except ValueError as exc:
        raise InvestigationError("scope_violation", "Fetched alert lacks a valid timestamp for scope check") from exc
    if doc_ts < scope.start_utc or doc_ts >= scope.end_utc:
        raise InvestigationError("scope_violation", "Fetched alert timestamp is outside investigation scope")

    if scope.allowed_source_ips:
        doc_ip = str(_nested_get(source, "data.srcip") or "")
        if doc_ip not in scope.allowed_source_ips:
            raise InvestigationError("scope_violation", "Fetched alert source_ip is outside investigation scope allowlist")

    if scope.allowed_usernames:
        doc_users = {
            str(u)
            for u in (_nested_get(source, "data.dstuser"), _nested_get(source, "data.srcuser"))
            if isinstance(u, str) and u
        }
        if not (doc_users & set(scope.allowed_usernames)):
            raise InvestigationError("scope_violation", "Fetched alert user is outside investigation scope allowlist")

    ident, untrusted = _extract_untrusted_record(doc, _COMMON_RECORD_ALLOWLIST)
    return {
        "query_dsl": prepared["query_dsl"],
        "subwindow": prepared["subwindow"],
        "effective_rule_ids": [ident["rule_id"]] if ident["rule_id"] else [],
        "status": "complete",
        "coverage": {
            "total_hits": 1,
            "returned_hits": 1,
            "truncated": False,
            "complete": True,
            "retention_sufficient": True,
            "reason": "ok",
        },
        "trusted_metadata": {
            "total_hits": 1,
            "returned_hits": 1,
            "rule_counts": {ident["rule_id"]: 1} if ident["rule_id"] else {},
            "identities": [ident],
        },
        "untrusted_records": [untrusted],
    }


def _build_default_catalog() -> dict[str, ReadOnlyToolSpec]:
    search_helpers = (_build_ssh_search_dsl, _parse_search_to_evidence, _extract_untrusted_record)
    specs = [
        ReadOnlyToolSpec(
            tool_id="query_ssh_failures",
            version="1.1.0",
            description="Read-only Wazuh Indexer query for SSH/PAM authentication failures in scope.",
            input_schema={
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "Optional UTC RFC3339 start within request scope"},
                    "end": {"type": "string", "description": "Optional UTC RFC3339 end within request scope"},
                    "source_ip": {"type": "string", "description": "Optional IPv4 address within scope"},
                    "username": {"type": "string", "description": "Optional username within scope"},
                    "include_40112": {"type": "boolean", "description": "Include prior 40112 events per 5715 V1"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": HARD_MAX_RESULTS_PER_QUERY},
                },
                "additionalProperties": False,
            },
            field_allowlist=_COMMON_RECORD_ALLOWLIST,
            prepare_fn=_prepare_query_ssh_failures,
            handler=_handle_query_ssh_failures,
            helper_fns=search_helpers,
        ),
        ReadOnlyToolSpec(
            tool_id="query_ssh_successes",
            version="1.1.0",
            description="Read-only Wazuh Indexer query for SSH successful logins (5715, 40112) in scope.",
            input_schema={
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "Optional UTC RFC3339 start within request scope"},
                    "end": {"type": "string", "description": "Optional UTC RFC3339 end within request scope"},
                    "source_ip": {"type": "string", "description": "Optional IPv4 address within scope"},
                    "username": {"type": "string", "description": "Optional username within scope"},
                    "require_both_ip_and_user": {"type": "boolean"},
                    "rule_ids": {"type": "array", "items": {"type": "string", "enum": list(SSH_SUCCESS_RULE_IDS)}},
                    "limit": {"type": "integer", "minimum": 1, "maximum": HARD_MAX_RESULTS_PER_QUERY},
                },
                "additionalProperties": False,
            },
            field_allowlist=_COMMON_RECORD_ALLOWLIST,
            prepare_fn=_prepare_query_ssh_successes,
            handler=_handle_query_ssh_successes,
            helper_fns=search_helpers,
        ),
        ReadOnlyToolSpec(
            tool_id="query_post_login_activity",
            version="1.1.0",
            description="Read-only Wazuh Indexer query for post-login sudo/user/FIM alerts in scope (agent-wide).",
            input_schema={
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "Optional UTC RFC3339 start within request scope"},
                    "end": {"type": "string", "description": "Optional UTC RFC3339 end within request scope"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": HARD_MAX_RESULTS_PER_QUERY},
                },
                "additionalProperties": False,
            },
            field_allowlist=_COMMON_RECORD_ALLOWLIST,
            prepare_fn=_prepare_query_post_login_activity,
            handler=_handle_query_post_login_activity,
            helper_fns=search_helpers,
        ),
        ReadOnlyToolSpec(
            tool_id="get_alert_by_identity",
            version="1.1.0",
            description="Read-only fetch of one alert by Indexer index_name and document_id, enforced within scope.",
            input_schema={
                "type": "object",
                "properties": {
                    "index_name": {"type": "string"},
                    "document_id": {"type": "string"},
                },
                "required": ["index_name", "document_id"],
                "additionalProperties": False,
            },
            field_allowlist=_COMMON_RECORD_ALLOWLIST,
            prepare_fn=_prepare_get_alert_by_identity,
            handler=_handle_get_alert_by_identity,
            helper_fns=(_extract_untrusted_record,),
        ),
    ]
    return {spec.tool_id: spec for spec in specs}


def _sign_receipt(receipt_body: dict[str, Any]) -> dict[str, Any]:
    signed = dict(receipt_body)
    signed["receipt_sha256"] = _canonical_sha256(receipt_body)
    return signed


def _verify_receipt_hash(receipt: dict[str, Any]) -> bool:
    if not isinstance(receipt, dict) or not isinstance(receipt.get("receipt_sha256"), str):
        return False
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    return _canonical_sha256(body) == receipt["receipt_sha256"]


class InvestigationService:
    """Policy-enforcing service for fixed read-only Wazuh Indexer investigations."""

    def __init__(self, cfg: dict[str, Any], *, now_fn: Callable[[], datetime] | None = None):
        self._base_cfg = cfg
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._catalog = _build_default_catalog()

    def now(self) -> datetime:
        return parse_utc(self._now_fn(), "now")

    def list_tools(self) -> list[dict[str, Any]]:
        return [spec.catalog_metadata() for spec in self._catalog.values()]

    def get_tool(self, tool_id: str) -> ReadOnlyToolSpec | None:
        return self._catalog.get(tool_id)

    def create_request(
        self,
        *,
        agent_id: str,
        start_utc: str | datetime,
        end_utc: str | datetime,
        allowed_source_ips: tuple[str, ...] | list[str] = (),
        allowed_usernames: tuple[str, ...] | list[str] = (),
        retention_earliest_utc: str | datetime | None = None,
        max_queries: int = DEFAULT_MAX_QUERIES,
        per_query_timeout_seconds: int = DEFAULT_QUERY_TIMEOUT_SECONDS,
        max_results_per_query: int = DEFAULT_MAX_RESULTS_PER_QUERY,
        ttl_seconds: int = DEFAULT_REQUEST_TTL_SECONDS,
        request_id: str | None = None,
    ) -> InvestigationRequest:
        now = self.now()
        ttl = _validate_positive_int(ttl_seconds, "ttl_seconds", 1, 86400)
        scope = InvestigationScope(
            agent_id=agent_id,
            start_utc=start_utc,
            end_utc=end_utc,
            allowed_source_ips=allowed_source_ips,
            allowed_usernames=allowed_usernames,
            retention_earliest_utc=retention_earliest_utc,
            now=now,
        )
        return InvestigationRequest(
            scope=scope,
            request_id=request_id or uuid.uuid4().hex,
            max_queries=max_queries,
            per_query_timeout_seconds=per_query_timeout_seconds,
            max_results_per_query=max_results_per_query,
            deadline_utc=now + timedelta(seconds=ttl),
        )

    def execute_tool(
        self,
        request: InvestigationRequest,
        tool_id: str,
        arguments: dict[str, Any] | None = None,
        *,
        raise_on_source_error: bool = False,
    ) -> dict[str, Any]:
        spec = self._catalog.get(tool_id)
        if spec is None:
            raise InvestigationError("unknown_tool", f"Tool '{_clean_text(tool_id, 64)}' is not in read-only catalog")
        if request.cancelled:
            request.status = "cancelled"
            raise InvestigationError("request_cancelled", "Investigation request has been cancelled")
        now = self.now()
        if request.is_expired(now):
            request.status = "expired"
            raise InvestigationError("request_expired", "Investigation request deadline has expired")
        if request.queries_used >= request.max_queries:
            raise InvestigationError("budget_exhausted", f"Query budget exhausted ({request.max_queries}/{request.max_queries})")

        validated_args = _validate_args_object({} if arguments is None else arguments, spec.input_schema)
        prepared = spec.prepare_fn(request.scope, validated_args, max_limit=request.max_results_per_query)

        remaining_deadline_s = (request.deadline_utc - now).total_seconds()
        effective_timeout = min(float(request.per_query_timeout_seconds), max(0.001, remaining_deadline_s))
        ro_cfg = _readonly_indexer_cfg(self._base_cfg, effective_timeout)

        request.status = "investigating"
        request.queries_used += 1
        invocation_id = uuid.uuid4().hex
        receipt_id = f"rcpt-{invocation_id[:16]}"
        executed_at = format_utc(now)
        dsl_sha256 = _canonical_sha256(prepared["query_dsl"])

        try:
            outcome = spec.handler(request.scope, prepared, cfg=ro_cfg)
            if request.is_expired(self.now()):
                request.status = "expired"
                raise InvestigationError("request_expired", "Investigation request deadline expired during execution")
            receipt_body = {
                "receipt_id": receipt_id,
                "invocation_id": invocation_id,
                "request_id": request.request_id,
                "tool_id": spec.tool_id,
                "tool_version": spec.version,
                "capability": spec.capability,
                "schema_sha256": spec.schema_sha256,
                "handler_sha256": spec.handler_sha256,
                "policy_version": request.policy_version,
                "executed_at_utc": executed_at,
                "scope": request.scope.to_dict(),
                "subwindow": outcome["subwindow"],
                "effective_rule_ids": outcome["effective_rule_ids"],
                "parameters": copy.deepcopy(validated_args),
                "query_dsl_sha256": dsl_sha256,
                "status": outcome["status"],
                "coverage": outcome["coverage"],
                "trusted_metadata": outcome["trusted_metadata"],
                "untrusted_records": outcome["untrusted_records"],
            }
            signed = _sign_receipt(receipt_body)
            request.receipts.append(signed)
            return copy.deepcopy(signed)
        except InvestigationError:
            raise
        except (IndexerSearchError, requests.RequestException, ValueError) as exc:
            err_msg = _sanitize_error_message(exc, self._base_cfg)
            partial_tokens = (
                "timed_out",
                "invalid_timed_out",
                "incomplete_shards",
                "invalid_shards",
                "incomplete_hits",
                "search_error",
                "terminated_early",
                "exact hits.total",
            )
            err_code = "source_partial" if any(tok in err_msg for tok in partial_tokens) else "source_unavailable"
            receipt_body = {
                "receipt_id": receipt_id,
                "invocation_id": invocation_id,
                "request_id": request.request_id,
                "tool_id": spec.tool_id,
                "tool_version": spec.version,
                "capability": spec.capability,
                "schema_sha256": spec.schema_sha256,
                "handler_sha256": spec.handler_sha256,
                "policy_version": request.policy_version,
                "executed_at_utc": executed_at,
                "scope": request.scope.to_dict(),
                "subwindow": prepared["subwindow"],
                "effective_rule_ids": prepared["effective_rule_ids"],
                "parameters": copy.deepcopy(validated_args),
                "query_dsl_sha256": dsl_sha256,
                "status": "error",
                "error": {"code": err_code, "message": err_msg},
                "coverage": {
                    "total_hits": None,
                    "returned_hits": 0,
                    "truncated": False,
                    "complete": False,
                    "retention_sufficient": False,
                    "reason": err_code,
                },
                "trusted_metadata": {"total_hits": None, "returned_hits": 0, "rule_counts": {}, "identities": []},
                "untrusted_records": [],
            }
            signed = _sign_receipt(receipt_body)
            request.receipts.append(signed)
            if raise_on_source_error:
                raise InvestigationError(err_code, err_msg) from exc
            return copy.deepcopy(signed)


def build_evidence_snapshot(request: InvestigationRequest) -> dict[str, Any]:
    """Assemble an immutable evidence snapshot over all receipts recorded for a request."""
    statuses = [r.get("status") for r in request.receipts]
    if not statuses:
        overall = "empty"
    elif all(s == "complete" for s in statuses):
        overall = "complete"
    elif any(s in {"complete", "partial"} for s in statuses):
        overall = "partial"
    else:
        overall = "error"

    snapshot_body = {
        "policy_version": request.policy_version,
        "request_id": request.request_id,
        "scope": request.scope.to_dict(),
        "budget": {
            "max_queries": request.max_queries,
            "queries_used": request.queries_used,
            "remaining_queries": request.remaining_queries(),
        },
        "overall_status": overall,
        "receipt_ids": [r["receipt_id"] for r in request.receipts],
        "receipts": copy.deepcopy(request.receipts),
    }
    snapshot_body["snapshot_sha256"] = _canonical_sha256(snapshot_body)
    return snapshot_body


def _receipt_span(rcpt: dict[str, Any]) -> tuple[datetime, datetime] | None:
    sub = rcpt.get("subwindow")
    if not isinstance(sub, dict):
        return None
    try:
        return parse_utc(sub.get("start"), "subwindow.start"), parse_utc(sub.get("end"), "subwindow.end")
    except ValueError:
        return None


def _covers_window(cover: dict[str, Any], target: dict[str, Any]) -> bool:
    c_span = _receipt_span(cover)
    t_span = _receipt_span(target)
    if c_span is None or t_span is None:
        return False
    return c_span[0] <= t_span[0] and c_span[1] >= t_span[1]


def evaluate_ssh_receipts(
    request: InvestigationRequest,
    receipts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate SSH pilot query signals strictly from verified, non-replayed receipts."""
    supplied = request.receipts if receipts is None else receipts
    if not isinstance(supplied, list):
        raise InvestigationError("receipt_mismatch", "receipts must be a list")

    stored_by_id = {r["receipt_id"]: r for r in request.receipts}
    verified: list[dict[str, Any]] = []
    for rcpt in supplied:
        if not isinstance(rcpt, dict):
            raise InvestigationError("receipt_mismatch", "Each receipt must be an object")
        rid = rcpt.get("receipt_id")
        if rcpt.get("request_id") != request.request_id or rid not in stored_by_id:
            raise InvestigationError("receipt_mismatch", "Receipt does not belong to this investigation request")
        if not _verify_receipt_hash(rcpt) or rcpt != stored_by_id[rid]:
            raise InvestigationError("receipt_mismatch", "Receipt failed integrity verification")
        verified.append(rcpt)

    scope_span = request.scope.end_utc - request.scope.start_utc

    def _qualifies_for_empty_proof(signal_name: str, rcpt: dict[str, Any]) -> bool:
        cov = rcpt.get("coverage") or {}
        if rcpt.get("status") != "complete" or cov.get("complete") is not True or cov.get("total_hits") != 0:
            return False
        span = _receipt_span(rcpt)
        if span is None or span[1] <= span[0]:
            return False
        duration = span[1] - span[0]
        params = rcpt.get("parameters") or {}

        if signal_name == "Q_prior_failures_24h":
            required = min(timedelta(hours=24), scope_span)
            # Playbook 5715/5760 do_not: filtering only by srcip misses non-IP 5503/5551 alerts.
            return duration >= required and bool(params.get("source_ip")) and bool(params.get("username"))

        if signal_name == "Q_historical_pair_30d":
            return (
                cov.get("retention_sufficient") is True
                and duration >= MIN_HISTORICAL_PAIR_SPAN
                and rcpt.get("effective_rule_ids") == ["5715"]
            )

        return True

    def _eval_signal(
        signal_name: str,
        matcher: Callable[[dict[str, Any]], bool],
    ) -> tuple[dict[str, Any], str | None]:
        matching = [r for r in verified if matcher(r)]
        if not matching:
            return {
                "answer": "unknown",
                "receipt_ids": [],
                "reason": "missing_receipt",
            }, f"{signal_name}: no verified receipt recorded"

        ids = [r["receipt_id"] for r in matching]
        partial_or_error = [r for r in matching if r.get("status") in {"partial", "error"}]

        positive_complete = [
            r for r in matching
            if r.get("status") == "complete" and isinstance((r.get("coverage") or {}).get("total_hits"), int)
            and (r.get("coverage") or {}).get("total_hits", 0) > 0
        ]
        if positive_complete:
            # Positive hits observed on a complete query; if another query for this signal was partial/error,
            # require a complete query covering that window or abstain on incomplete total coverage.
            uncovered = [
                f for f in partial_or_error
                if not any(c.get("status") == "complete" and _covers_window(c, f) for c in matching)
            ]
            hits = (positive_complete[0].get("coverage") or {}).get("total_hits", 0)
            miss = (
                f"{signal_name}: partial_or_uncovered_error_receipt"
                if uncovered else None
            )
            return {
                "answer": "yes",
                "receipt_ids": ids,
                "total_hits": hits,
                "partial": bool(uncovered),
                "reason": "positive_hits_observed",
            }, miss

        positive_partial = [
            r for r in matching
            if r.get("status") == "partial" and isinstance((r.get("coverage") or {}).get("total_hits"), int)
            and (r.get("coverage") or {}).get("total_hits", 0) > 0
        ]
        if positive_partial:
            hits = (positive_partial[0].get("coverage") or {}).get("total_hits", 0)
            return {
                "answer": "yes",
                "receipt_ids": ids,
                "total_hits": hits,
                "partial": True,
                "reason": "positive_hits_on_partial_coverage",
            }, f"{signal_name}: partial_truncated_coverage"

        complete_zero = [r for r in matching if _qualifies_for_empty_proof(signal_name, r)]
        if complete_zero:
            uncovered = [
                f for f in partial_or_error
                if not any(_covers_window(c, f) for c in complete_zero)
            ]
            if not uncovered:
                return {
                    "answer": "no",
                    "receipt_ids": [r["receipt_id"] for r in complete_zero],
                    "total_hits": 0,
                    "partial": False,
                    "reason": "verified_empty_with_complete_coverage",
                }, None
            reasons = sorted({str((r.get("coverage") or {}).get("reason") or r.get("status") or "incomplete") for r in uncovered})
            return {
                "answer": "unknown",
                "receipt_ids": ids,
                "reason": f"uncovered_incomplete:{','.join(reasons)}",
            }, f"{signal_name}: uncovered failed/partial query ({','.join(reasons)})"

        reasons = sorted({str((r.get("coverage") or {}).get("reason") or r.get("status") or "incomplete") for r in matching})
        # Distinguish a complete zero query that failed span/parameter requirements from raw source error.
        if all(r.get("status") == "complete" for r in matching):
            reason_tag = "insufficient_window_or_filter_coverage"
        else:
            reason_tag = ",".join(reasons)
        return {
            "answer": "unknown",
            "receipt_ids": ids,
            "reason": reason_tag,
        }, f"{signal_name}: incomplete or insufficient coverage ({reason_tag})"

    sig_specs = [
        ("Q_prior_failures_24h", lambda r: r.get("tool_id") == "query_ssh_failures"),
        (
            "Q_subsequent_success",
            lambda r: r.get("tool_id") == "query_ssh_successes"
            and not (r.get("parameters") or {}).get("require_both_ip_and_user", False),
        ),
        (
            "Q_historical_pair_30d",
            lambda r: r.get("tool_id") == "query_ssh_successes"
            and bool((r.get("parameters") or {}).get("require_both_ip_and_user", False)),
        ),
        ("Q_post_login_activity", lambda r: r.get("tool_id") == "query_post_login_activity"),
    ]

    signals: dict[str, dict[str, Any]] = {}
    missing_reasons: list[str] = []
    derived_ids: list[str] = []
    for name, matcher in sig_specs:
        sig_out, miss = _eval_signal(name, matcher)
        signals[name] = sig_out
        if miss:
            missing_reasons.append(miss)
        for rid in sig_out["receipt_ids"]:
            if rid not in derived_ids:
                derived_ids.append(rid)

    if missing_reasons:
        decision = "abstain_needs_evidence"
        if request.status not in {"cancelled", "expired"}:
            request.status = "needs_evidence"
    else:
        decision = "evidence_complete"
        if request.status not in {"cancelled", "expired"}:
            request.status = "completed"

    return {
        "policy_version": request.policy_version,
        "request_id": request.request_id,
        "evidence_origin": "code_evaluated_from_receipts",
        "decision": decision,
        "signals": signals,
        "missing_evidence_reasons": missing_reasons,
        "derived_from_receipt_ids": derived_ids,
    }
