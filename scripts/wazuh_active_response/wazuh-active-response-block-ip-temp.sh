#!/usr/bin/env bash
# Versioned Wazuh Active Response script for bounded temporary source IP containment (#22 / R4.2).
# Scope: ONLY block_source_ip_temporary / unblock_source_ip_temporary with strict ownership handles.
set -euo pipefail

SCRIPT_VERSION="1.0.0"
STATE_DIR="${WAZUH_AR_STATE_DIR:-/var/ossec/var/run}"
STATE_FILE="${STATE_DIR}/wazuh-ai-rem-state.json"
PROTECTED_FILE="${WAZUH_AR_PROTECTED_FILE:-/etc/wazuh-ai-remediation/protected_ips.conf}"
IPTABLES_BIN="${WAZUH_AR_IPTABLES_BIN:-iptables}"
PYTHON_BIN="${WAZUH_AR_PYTHON_BIN:-python3}"

log_msg() {
  printf '%s wazuh-ai-ar-block-ip[%s]: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SCRIPT_VERSION" "$1" >&2
}

validate_inputs_py() {
  local stdin_line=""
  if [[ "${1:-}" == "parse_stdin" ]]; then
    IFS= read -r stdin_line || true
  fi
  WAZUH_AR_STDIN_LINE="$stdin_line" "$PYTHON_BIN" - "$@" <<'PY'
import ipaddress, json, os, re, sys, time

mode = sys.argv[1]
if mode == "parse_stdin":
    raw = os.environ.get("WAZUH_AR_STDIN_LINE") or sys.stdin.readline()
    if not raw.strip():
        raise SystemExit("empty_stdin_payload")
    payload = json.loads(raw)
    params = payload.get("parameters") or {}
    alert = params.get("alert") or {}
    data = alert.get("data") or {}
    cmd = str(data.get("operation") or payload.get("command") or "").strip().lower()
    if cmd not in {"add", "delete"}:
        raise SystemExit(f"unsupported_command:{cmd}")
    srcip = str(data.get("srcip") or data.get("source_ip") or "").strip()
    execution_id = str(data.get("execution_id") or "").strip()
    rule_handle = str(data.get("rule_handle") or "").strip()
    ttl_raw = data.get("ttl_seconds", 300 if cmd == "add" else None)
elif mode == "validate_args":
    cmd = str(sys.argv[2]).strip().lower()
    if cmd not in {"add", "delete"}:
        raise SystemExit(f"unsupported_command:{cmd}")
    srcip = sys.argv[3]
    execution_id = sys.argv[4]
    rule_handle = sys.argv[5]
    ttl_raw = sys.argv[6] if len(sys.argv) > 6 else (300 if cmd == "add" else None)
else:
    raise SystemExit("unknown_helper_mode")

if not re.fullmatch(r"^[A-Za-z0-9._-]{1,64}$", execution_id):
    raise SystemExit("invalid_execution_id")
if not re.fullmatch(r"^wazuh-ai-rem:[A-Za-z0-9._:-]{1,96}$", rule_handle):
    raise SystemExit("invalid_rule_handle")
if not rule_handle.startswith(f"wazuh-ai-rem:{execution_id}:"):
    raise SystemExit("rule_handle_owner_mismatch")

parsed = ipaddress.ip_address(srcip)
if parsed.version != 4 or str(parsed) != srcip:
    raise SystemExit("invalid_ipv4")
blocked_nets = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
)
if any(parsed in net for net in blocked_nets):
    raise SystemExit("protected_ipv4_cidr")

protected_set = set()
env_prot = os.environ.get("WAZUH_AR_PROTECTED_IPS", "")
for tok in re.split(r"[,\s]+", env_prot.strip()):
    if tok:
        protected_set.add(tok)
prot_file = os.environ.get("WAZUH_AR_PROTECTED_FILE", "/etc/wazuh-ai-remediation/protected_ips.conf")
if os.path.isfile(prot_file):
    with open(prot_file, encoding="utf-8") as fh:
        for line in fh:
            cleaned = line.split("#", 1)[0].strip()
            if cleaned:
                protected_set.add(cleaned)
if srcip in protected_set:
    raise SystemExit("protected_ipv4_allowlist")

if cmd == "add":
    ttl_val = int(ttl_raw)
    if isinstance(ttl_raw, bool) or ttl_val < 60 or ttl_val > 600:
        raise SystemExit("invalid_ttl_seconds")
else:
    if ttl_raw is None or ttl_raw == "":
        ttl_val = 0
    elif isinstance(ttl_raw, bool):
        raise SystemExit("invalid_ttl_seconds")
    else:
        ttl_val = int(ttl_raw)
        if ttl_val < 0:
            raise SystemExit("invalid_ttl_seconds")

print(json.dumps({
    "command": cmd,
    "source_ip": srcip,
    "execution_id": execution_id,
    "rule_handle": rule_handle,
    "ttl_seconds": ttl_val,
    "now_epoch": int(time.time()),
}))
PY
}

iptables_owned_py() {
  "$PYTHON_BIN" - "$IPTABLES_BIN" "$@" <<'PY'
import shlex, subprocess, sys

iptables_bin = sys.argv[1]
mode = sys.argv[2]
handle = sys.argv[3]

proc = subprocess.run([iptables_bin, "-S", "INPUT"], capture_output=True, text=True, check=False)
matches = []
for line in (proc.stdout or "").splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        tokens = shlex.split(line)
    except ValueError:
        continue
    if tokens[:2] != ["-A", "INPUT"]:
        continue
    if any(tokens[i] == "--comment" and i + 1 < len(tokens) and tokens[i + 1] == handle for i in range(len(tokens))):
        matches.append(tokens)

if mode == "present":
    raise SystemExit(0 if matches else 1)
if mode == "delete":
    for tokens in matches:
        subprocess.run([iptables_bin, "-D", "INPUT", *tokens[2:]], check=True)
    raise SystemExit(0)
raise SystemExit("unknown_iptables_mode")
PY
}

rule_present_in_iptables() {
  iptables_owned_py present "$1"
}

delete_owned_rule() {
  iptables_owned_py delete "$1"
}

state_update_py() {
  "$PYTHON_BIN" - "$STATE_FILE" "$@" <<'PY'
import fcntl, json, os, sys, time

state_file = sys.argv[1]
op = sys.argv[2]
os.makedirs(os.path.dirname(state_file) or ".", exist_ok=True)
lock_path = f"{state_file}.lock"

with open(lock_path, "a+", encoding="utf-8") as lock_fh:
    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
    try:
        state = {}
        if os.path.isfile(state_file):
            try:
                with open(state_file, encoding="utf-8") as fh:
                    loaded = json.load(fh)
                    if isinstance(loaded, dict):
                        state = loaded
            except Exception:
                state = {}

        if op == "add":
            handle, execution_id, source_ip, ttl_s = sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
            now_epoch = int(time.time())
            if handle in state:
                # Idempotent callback: NEVER reset expires_at_epoch for an existing rule
                print("already_present")
            else:
                state[handle] = {
                    "rule_handle": handle,
                    "owner_execution_id": execution_id,
                    "source_ip": source_ip,
                    "ttl_seconds": ttl_s,
                    "created_at_epoch": now_epoch,
                    "expires_at_epoch": now_epoch + ttl_s,
                }
                tmp = f"{state_file}.tmp.{os.getpid()}"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(state, fh, sort_keys=True)
                os.replace(tmp, state_file)
                print("added")
        elif op == "check_delete":
            handle, execution_id = sys.argv[3], sys.argv[4]
            entry = state.get(handle)
            if entry and entry.get("owner_execution_id") != execution_id:
                raise SystemExit("ownership_mismatch_preserved_existing_rule")
            print("ok")
        elif op == "remove":
            handle = sys.argv[3]
            if handle in state:
                del state[handle]
                tmp = f"{state_file}.tmp.{os.getpid()}"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(state, fh, sort_keys=True)
                os.replace(tmp, state_file)
            print("removed")
        elif op == "observe":
            handle = sys.argv[3]
            entry = state.get(handle)
            print(json.dumps(entry or {}))
        elif op == "due_expired":
            now_epoch = int(time.time())
            for handle, entry in list(state.items()):
                if isinstance(entry, dict) and int(entry.get("expires_at_epoch", 0)) <= now_epoch:
                    print(handle)
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
PY
}

if [[ "${1:-}" == "--observe" ]]; then
  HANDLE="${2:-}"
  [[ "$HANDLE" =~ ^wazuh-ai-rem:[A-Za-z0-9._:-]{1,96}$ ]] || { echo '{"state":"unknown","reason":"invalid_rule_handle"}'; exit 1; }
  ENTRY_JSON="$(state_update_py observe "$HANDLE")"
  if rule_present_in_iptables "$HANDLE"; then
    "$PYTHON_BIN" - "$HANDLE" "$ENTRY_JSON" <<'PY'
import json, sys
handle = sys.argv[1]
entry = json.loads(sys.argv[2] or "{}")
print(json.dumps({
    "state": "applied",
    "rule_handle": handle,
    "owner_execution_id": entry.get("owner_execution_id", ""),
    "source_ip": entry.get("source_ip", ""),
    "expires_at_epoch": entry.get("expires_at_epoch"),
}))
PY
  else
    printf '{"state":"absent","rule_handle":"%s"}\n' "$HANDLE"
  fi
  exit 0
fi

if [[ "${1:-}" == "--cleanup-expired" ]]; then
  while IFS= read -r expired_handle; do
    if [[ -n "$expired_handle" ]]; then
      delete_owned_rule "$expired_handle"
      state_update_py remove "$expired_handle" >/dev/null
      log_msg "auto-expired owned rule $expired_handle"
    fi
  done < <(state_update_py due_expired)
  exit 0
fi

PARSED_JSON="$(validate_inputs_py parse_stdin)"
CMD="$("$PYTHON_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["command"])' "$PARSED_JSON")"
SOURCE_IP="$("$PYTHON_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["source_ip"])' "$PARSED_JSON")"
EXECUTION_ID="$("$PYTHON_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["execution_id"])' "$PARSED_JSON")"
RULE_HANDLE="$("$PYTHON_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["rule_handle"])' "$PARSED_JSON")"
TTL_SECONDS="$("$PYTHON_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["ttl_seconds"])' "$PARSED_JSON")"

if [[ "$CMD" == "add" ]]; then
  if rule_present_in_iptables "$RULE_HANDLE"; then
    state_update_py add "$RULE_HANDLE" "$EXECUTION_ID" "$SOURCE_IP" "$TTL_SECONDS" >/dev/null
    log_msg "idempotent no-op: rule $RULE_HANDLE already present (TTL preserved)"
    exit 0
  fi
  "$IPTABLES_BIN" -I INPUT 1 -s "$SOURCE_IP" -m comment --comment "$RULE_HANDLE" -j DROP
  state_update_py add "$RULE_HANDLE" "$EXECUTION_ID" "$SOURCE_IP" "$TTL_SECONDS" >/dev/null
  log_msg "added temporary block for $SOURCE_IP handle=$RULE_HANDLE ttl=${TTL_SECONDS}s"
  exit 0
fi

if [[ "$CMD" == "delete" ]]; then
  state_update_py check_delete "$RULE_HANDLE" "$EXECUTION_ID" >/dev/null
  delete_owned_rule "$RULE_HANDLE"
  state_update_py remove "$RULE_HANDLE" >/dev/null
  log_msg "deleted owned block handle=$RULE_HANDLE source_ip=$SOURCE_IP"
  exit 0
fi
