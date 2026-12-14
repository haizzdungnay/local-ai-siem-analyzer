# Runbook Phát hành & Nghiệm thu Độc lập MVP (`#28` / R6.3)

> **Phạm vi phát hành cục bộ hiện tại:** **Web-Approval-Only** (`/approvals` trên loopback `127.0.0.1:8765`).
> - **Đã chốt (`2026-12-14`):** phát hành đồ án giữ **Web-Approval-Only**. Kênh **Telegram (`#19`, `#20`)** và **Email / đồng bộ đa kênh (`#25`)** chuyển sang **hướng phát triển hậu đồ án**, ngoài phạm vi MVP và **chưa nghiệm thu** (không dùng mock để đóng gate). Lý do: mỗi kênh cần pairing/token hoặc SMTP thật, poller/callback bền vững và đồng bộ quyết định đa kênh, trong khi luồng duyệt Web 2 bước + Step-Up đã đủ chứng minh mô hình duyệt có kiểm soát.
> - Không mở thêm bất kỳ action ghi nào ngoài `block_source_ip_temporary` (TTL mặc định `300s`, khoảng `60..600s`) trên **1 victim Linux lab** duy nhất trong `remediation.allowed_live_agent_ids`.
> - **Mặc định fail-closed trên Git:** `remediation.enabled: false`, `remediation.execution_mode: "fake_dry_run"`, `operator_auth.enabled: false`, `investigation.enabled: false`, `endpoint_probe.enabled: false`, bind `127.0.0.1:8765`.
> - **Containment ≠ Xử lý sạch xâm nhập (`eradication_not_proven=true`):** chặn tạm một IP nguồn chỉ chứng minh gói tin từ IP đó bị DROP trong TTL, không chứng minh victim sạch persistence/tài khoản mới/SUID/cron.

---

## 1. Bảng Freeze Release & Ranh giới Bằng chứng

| Thuộc tính | Giá trị đóng băng (`main`) | Ghi chú |
|---|---|---|
| `git SHA` | `112394e` *(cộng tài liệu replay độc lập `#28` & held-out AI-operator Ollama 2026-12-14)* | Manifest tiền held-out mới nhất (lab thứ 2, Ollama `qwen2.5:7b` + RAG): [manifest-20261214T062806Z.json](../eval/manifests/manifest-20261214T062806Z.json) (`manifest_sha256=2b4dfd910d99722b80a6a81b12463e8c843243dde4db6cb2c0660ad4490ef09b`, `FREEZE OK` trước & sau); lượt deepseek: [manifest-20261214T035528Z.json](../eval/manifests/manifest-20261214T035528Z.json); lượt trước: [manifest-20261212T072112Z.json](../eval/manifests/manifest-20261212T072112Z.json) |
| `script_name` | `wazuh-active-response-block-ip-temp` | Đóng gói tại `scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh` (LF) |
| `script_sha256` | `9efe0c8cdbf66f71dfe35ec6e2d9d06ec6081533a7f44d475eb0d836bbb13559` | `ActionRegistry` tự kiểm trực tiếp từ file đóng gói (đã đối chiếu khớp trên victim Linux của cả 2 lab) |
| `REMEDIATION_POLICY_VERSION` | `remediation-policy-v1` | `ai_module/remediation_actions/registry.py` |
| `PLAN_SCHEMA_VERSION` | `remediation-plan-v1` | `ai_module/remediation_actions/registry.py` |
| `SCHEMA_VERSION` (SQLite) | `12` | Migration v11→v12 nguyên tử (`ai_module/dashboard_store.py`) |
| Suite kiểm thử tự động | `1118 passed, 2 skipped` (`e4991ae`, CI 4/4 PASS) | Kết hợp cùng kiểm chứng live & pre-replay tại `docs/live-acceptance-20261212.md`, `docs/live-acceptance-20261214.md` & `docs/heldout-report-ai-operator-deepseek-20261214.md` |

### Phân biệt rõ trạng thái `implemented` / `mock` / `live`

| Thành phần | Trạng thái mã nguồn (`implemented`) | Kiểm chứng giả lập (`mock`) | Kiểm chứng lab thật (`live`) |
|---|---|---|---|
| R0/R1 Phân tích + Điều tra chỉ đọc Indexer `:9200` (`#14`, `#15`) | Đã cài đặt (`investigation.enabled: false` mặc định) | PASS (`test_investigation_service.py`, `test_window_investigation.py`) | **PASS (Gateway + Indexer `:9200` với user chỉ đọc `wazuh_ai_reader` + `SiemMcpServer`)** — xem `docs/live-acceptance-20261212.md` & `docs/live-acceptance-20261214.md` *(đối chứng Ollama `qwen2.5:7b` + RAG xem `docs/ollama-rag-crosscheck-20261212.md`)* |
| R2.1 Auth, RBAC, CSRF, Step-Up (`/api/auth/*`) | Đã cài đặt (`operator_auth.enabled: false` mặc định) | PASS (`test_operator_auth.py`, `test_r6_safety_matrix.py`) | **PASS (loopback + trình duyệt thật & pre-replay `403` RBAC/cross-approver, thu hồi session sau restore)** *(TLS reverse proxy ngoài loopback giữ là gate riêng)* |
| R5.1 Web Approval UI (`/approvals`, 2-step + diff) | Đã cài đặt (loopback `127.0.0.1:8765`, đã vá CSS mobile `390px` ở `743f35a`) | PASS (`test_web_approval_ui.py`) | **PASS (trình duyệt thật, `fake_dry_run` + D.1 live `RemediationExecutorLoop` + lượt `H01`/`H02` qua AI browser subagent; replay độc lập lab thứ 2 `2026-12-14`)** |
| R4.1 Worker durable journal, fencing CAS, reconcile, kill switch, hardening hàng đợi | Đã cài đặt (`remediation.enabled: false` mặc định) | PASS (`test_remediation_worker.py`, `test_r6_safety_matrix.py`) | **PASS** (preflight, journal, Kill Switch, `timeout → uncertain → reconcile → cleanup`, `RemediationExecutorLoop`, `execution_permanently_refused`, `paused_for_reapproval`, retention prune & backup/restore `recovery_required=1`) |
| R4.2 `WazuhBlockIpAdapter` + `SshEndpointProbe` + script `.sh` | Đã cài đặt (`execution_mode: "fake_dry_run"` mặc định) | PASS (`test_wazuh_block_ip_adapter.py`) | **PASS** (`allow/block`, `blocked_traffic=true`, `admin_reachable=true`, idempotent không reset TTL, tự cleanup hết TTL + systemd timer 30s giữ nguyên rule canary) |
| R6.2 Thực nghiệm Held-Out (`#27`) | Bộ tổng hợp `eval/study_metrics.py` (`--require-live` & `--require-live-ai-operator`) | PASS (`test_study_metrics.py`) | **PARTIAL-LIVE (`live_lab_human` `2026-12-12` script-driven + `live_lab_ai_operator` `H01`–`H04` deepseek & **Ollama `qwen2.5:7b` + RAG** trên lab thứ 2, qua `RemediationExecutorLoop` & live AR `2026-12-14`)** — `docs/heldout-report-ai-operator-ollama-20261214.md` / `docs/heldout-report-ai-operator-deepseek-20261214.md` / `docs/heldout-report-20261212.md`; *gate người vận hành thật (`--require-live`) không đóng: chốt `2026-12-14` (hướng B) ghi nhận giới hạn "chỉ có số liệu AI operator" (`docs/bcbv-fact-sheet.md` Mục 4) thay vì chạy phiên người thật* |
| R3/R5 Telegram (`#19`, `#20`) & Email (`#25`) | Không chạy trong phát hành cục bộ | Mock unit tests notifier | **NGOÀI PHẠM VI MVP — hậu đồ án** (chưa nghiệm thu; phát hành giữ Web-Approval-Only) |

---

## 2. Thiết lập ban đầu & Kiểm chứng Dry-Run trên `/approvals`

Mọi thay đổi opt-in **chỉ** thực hiện trên file local bị gitignore `ai_module/config.yaml` (không sửa default an toàn trong `ai_module/config.example.yaml` hay commit credential lên Git).

1. **Sinh hash mật khẩu operator** (dùng `werkzeug.security` scrypt qua `hash_operator_password`) và nạp qua biến môi trường:
   ```powershell
   $env:SIEM_OPERATOR_PASSWORD_HASH = python -c "import sys; sys.path.insert(0,'ai_module'); from operator_auth import hash_operator_password; print(hash_operator_password('Replace-With-Strong-Operator-Pass!'))"
   ```
2. **Cấu hình local `ai_module/config.yaml`** (ví dụ dùng IP RFC 5737):
   - Bật `operator_auth.enabled: true` với `bootstrap_operator.password_hash_env: "SIEM_OPERATOR_PASSWORD_HASH"` (`role: "approver"`).
   - Khai báo `remediation`:
     - `enabled: true`
     - `execution_mode: "fake_dry_run"` (luôn kiểm chứng dry-run trước khi chuyển live)
     - `inventory`: liệt kê `asset_id`, `agent_id`, `hostname`, `ip_address`, `os_family: "linux"`, `inventory_revision`
     - `protected_ips`: IP Manager (`192.0.2.10`), Indexer, Gateway (`192.0.2.1`), DNS, máy trạm quản trị (`198.51.100.1`)
     - `protected_cidrs`: dải quản trị nội bộ (nếu có)
     - `nat_shared_source_ips`: các IP NAT/dùng chung cần chặn auto-block
3. **Chạy kiểm chứng dry-run:**
   - Khởi động dashboard trên `127.0.0.1:8765` (chỉ truy cập từ xa qua TLS reverse proxy nội bộ có xác thực riêng theo `docs/security-governance.md`).
   - Mở `/approvals`, đăng nhập, kiểm tra cookie `HttpOnly` + `SameSite=Strict`, xem diff/effects/rollback, thực hiện Review (Bước 1) → Step-Up Reauth (`/api/auth/reauth`) → Confirm (Bước 2).
   - Xác nhận execution hoàn tất ở `execution_mode: "fake_dry_run"` (`simulated: true`) và tự cleanup sau TTL.
   - Execution đã duyệt được `RemediationExecutorLoop` dispatch tự động (chu kỳ `remediation.execution_poll_seconds`, mặc định `2s`; chỉ chạy khi `remediation.enabled: true`); execution quá `deadline_at` được chuyển `expired`. Nếu execution nằm `queued` quá vài giây, kiểm tra log dashboard.
   - **Evidence phải còn tươi:** worker từ chối dispatch nếu plan đã tạo quá `remediation.max_evidence_age_seconds` (mặc định `60s`, cho phép `30..600`) → `paused_for_reapproval` (`evidence_stale`). Trang `/approvals` có dòng **Độ tươi evidence** đếm ngược số giây còn lại (vàng khi sắp hết hạn, đỏ khi đã quá hạn) và giải thích rõ khi execution bị dừng vì evidence cũ. Người duyệt nên đăng nhập + Step-Up **trước**, rồi Review/Confirm khi còn hạn; nếu quá hạn, chạy lại điều tra và nộp `plan_version` mới.

---

## 3. Kích hoạt Opt-In Live `wazuh_active_response` (1 Victim Linux duy nhất)

Chỉ chuyển từ `fake_dry_run` sang `wazuh_active_response` sau khi **xác nhận rõ** với operator về `agent_id`, danh sách `protected_ips`, IP nguồn tấn công thử nghiệm và `ttl_seconds` (mặc định `300s`):

1. **Triển khai & đối chiếu SHA-256 trên victim Linux** (Wazuh `4.9.x` gửi `"!wazuh-active-response-block-ip-temp"` nên **không** cần khai báo `<command>` trên Manager; `endpoint_probe.ssh_user` phải chạy được `--observe` không qua `sudo`, tức là `root` dùng khóa giới hạn nguồn máy quản trị):
   ```bash
   sha256sum scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh
   # Phải khớp đúng: 9efe0c8cdbf66f71dfe35ec6e2d9d06ec6081533a7f44d475eb0d836bbb13559
   install -o root -g wazuh -m 0750 wazuh-active-response-block-ip-temp.sh /var/ossec/active-response/bin/wazuh-active-response-block-ip-temp
   ```
2. **Tạo `/etc/wazuh-ai-remediation/protected_ips.conf` trên victim** (ví dụ RFC 5737):
   ```text
   192.0.2.10   # Wazuh Manager / Indexer
   192.0.2.1    # Lab Gateway / DNS
   198.51.100.1 # Workstation quản trị
   ```
3. **Cài timer cleanup độc lập trên victim** (chạy mỗi 30s qua systemd timer/cron, độc lập dashboard/LLM):
   ```bash
   /var/ossec/active-response/bin/wazuh-active-response-block-ip-temp --cleanup-expired
   ```
4. **Cập nhật `ai_module/config.yaml` (local):**
   - Đặt `remediation.execution_mode: "wazuh_active_response"` và `remediation.allowed_live_agent_ids: ["001"]` (tối đa 1 victim Linux cụ thể, cấm `"all"`/`"*"`).
   - Cấu hình `wazuh` (`host`, `port: 55000`, `user`, `password` thực trong config local/env).
   - Bật `remediation.endpoint_probe`: `enabled: true`, `mode: "ssh_observe"`, `ssh_user`, `ssh_identity_path`, và `traffic_probe_*` (để `verify()` và `cleanup()` đo thật `rule_present`, `owner_execution_id`, `blocked_traffic`, `admin_reachable` thay vì fail-closed `endpoint_probe_unconfigured`).

---

## 4. Quy trình Vận hành Khẩn cấp & Khôi phục

| Tình huống | Lệnh / API thao tác | Tác dụng & Nguyên tắc an toàn |
|---|---|---|
| **Hạ quyền / thu hồi role** | `OperatorAuthService.update_operator_role(..., role_version+1)` | Tăng `role_version`, vô hiệu ngay cả session hiện hữu lẫn pending `confirm` |
| **Thu hồi toàn bộ phiên** | `POST /api/auth/revoke-all` (`{"confirm": true}`, kèm `X-CSRF-Token`) | Hủy toàn bộ `operator_sessions` & `approval_challenges` đang hoạt động |
| **Kích hoạt Kill Switch** | `POST /api/remediation/kill-switch` (`{"active": true, "reason": "..."}`) | Hủy queued execution, chặn mọi dispatch mới (`kill_switch_active`), thu hồi grant; **vẫn giữ nguyên** quyền chạy durable cleanup (`run_due_cleanups`) để gỡ rule hết TTL |
| **Tắt hẳn remediation** | Đặt `remediation.enabled: false` trong `config.yaml` và khởi động lại | Fail-closed mọi API/worker remediation mới |
| **Xử lý `uncertain`** | `GET /api/remediation/executions/<id>/journal` → `POST /api/remediation/executions/<id>/reconcile` (`force=false`) | Quan sát trạng thái thật qua `--observe` (không blind retry); cập nhật `succeeded` hoặc `failed` (`reconciled_absent`) |
| **Cleanup thất bại (`cleanup_status=failed`)** | Chạy đúng `manual_recovery_cmd` trên victim (xem mục 4 `docs/r4-wazuh-block-ip-runbook.md`) | Dùng `python3 -c` + `shlex.split` khớp chính xác `--comment <resource_handle>`, **cấm `iptables -F`** và không dùng `xargs` |
| **Job phân tích/report kẹt `pending`** | `GET /api/runtime/health` (quyền `read`); xem log cảnh báo `SQLite write transaction held the lock …` | `status` `ok`/`degraded`/`dead`/`stopped`, mỗi loop (`worker`, `scheduler`, `delivery`) có `alive`, `last_poll_at`, `last_claim_at`, `last_error_code` (`sqlite_busy` khi DB bị khóa), `consecutive_errors`. Loop tự retry có backoff (tối đa `30s`); chỉ khởi động lại dashboard khi `status="dead"`. Cảnh báo log nêu tên hàm giữ khóa ghi ≥ `2s` |
| **Backup / Restore DB** | `GET /api/maintenance/preview` → `POST /api/maintenance/backup` → `POST /api/maintenance/restore` | Restore tự đặt `recovery_required=1`, thu hồi session/challenge/grant, chuyển lock sang `uncertain_hold`; yêu cầu `POST /api/remediation/recovery/reconcile` sau step-up trước khi chạy lại |

---

## 5. Checklist Replay cho Reviewer Độc lập

1. **Chuẩn bị:** xác nhận `git status` sạch, `script_sha256` khớp, `protected_ips.conf` đủ Manager/Admin/Gateway/DNS, và `remediation.enabled: false` ở baseline Git.
2. **Luồng chính End-to-End (SSH lab → Evidence → Web 2 bước → Block verified → Rollback verified):**
   - Bắn kịch bản SSH brute-force từ nguồn thử nghiệm sang victim Linux; chạy điều tra chỉ đọc qua Indexer `:9200` (`InvestigationService`).
   - Mở `/approvals` bằng tài khoản `approver`, kiểm tra diff/effects/rollback/evidence refs; thực hiện **Review (Bước 1)** → **Step-Up Reauth** → **Confirm (Bước 2)**.
   - Xác nhận execution đạt `status = "succeeded"`, `simulated = false`, `verify.details.containment_only = true`, `eradication_not_proven = true`, gói tin từ IP nguồn bị DROP thật và đường SSH/dashboard quản trị vẫn thông.
   - Đợi hết TTL (hoặc gọi `/api/remediation/executions/<id>/cleanup`), xác nhận `cleanup_status = "completed"` và `--observe <handle>` trả `{"state": "absent"}` trong khi rule quản trị có sẵn vẫn nguyên vẹn.
3. **Các ca kiểm tra bắt buộc:**
   - [ ] **Reject:** bấm Reject ở Bước 1/Bước 2 → `plan.status = "rejected"`, 0 dispatch.
   - [ ] **Expiry:** để quá `expires_at` của challenge hoặc plan → bị từ chối, 0 dispatch.
   - [ ] **Sai người / sai quyền:** `viewer`/`reviewer` hoặc `approver-2` dùng challenge của `approver-1` → `403`, 0 dispatch.
   - [ ] **Đổi kế hoạch / hash cũ:** gửi `expected_plan_sha256` của bản cũ → `409 plan_hash_mismatch`; nộp lại cặp `(request_id, plan_version)` đã có → `409 plan_version_conflict` (plan cũ giữ nguyên trạng thái và challenge); sửa scope sau duyệt → `paused_for_reapproval`.
   - [ ] **Duplicate / race:** gửi confirm/worker trùng → `UNIQUE` + lock + CAS chỉ tạo tối đa 1 execution và 1 rule, không reset TTL khi callback lặp.
   - [ ] **Crash / timeout:** ngắt hoặc timeout sau dispatch → `uncertain` (`uncertain_hold`) → `reconcile` qua `--observe` (0 blind retry) → cleanup thành công.
   - [ ] **Retention prune & backup restore:** chạy prune job cũ không xóa mất `remediation_plans` / `remediation_executions` / `remediation_resource_locks` / `remediation_dispatch_journal` đang hoạt động; restore backup kích hoạt `recovery_required=1` và thu hồi token cũ.

### Biên bản replay độc lập (`2026-12-14`, lab thứ 2 — máy Trung Nguyên, AI operator)

Toàn bộ checklist Mục 5 đã replay **live** `wazuh_active_response` trên `agent_id="001"` (cài AR theo Mục 3 trên lab này) — chi tiết tại [live-acceptance-20261214.md](live-acceptance-20261214.md#4-replay-độc-lập-runbook-28-mục-5-reviewer-thứ-2-máy-lab-trung-nguyên):

- [x] Luồng chính E2E qua UI `/approvals` → `RemediationExecutorLoop` → block verified → rollback TTL verified.
- [x] Reject · [x] Expiry · [x] Sai người / sai quyền · [x] Hash cũ + supersede · [x] Sửa scope (`inventory_state_drift`) · [x] Duplicate / race · [x] Timeout → `uncertain` → reconcile → cleanup · [x] Retention prune & backup/restore.
- Phát hiện: ngưỡng evidence `60s` cố định (dễ `evidence_stale` khi người duyệt chậm; **đã sửa `#47`**, replay lại ca evidence cũ PASS — xem `docs/live-acceptance-20261214.md` Mục 5); nộp plan trùng `(request_id, plan_version)` trả `500` thay vì `409` (**đã sửa `#48`**: `409 plan_version_conflict`); thread `dashboard-worker` chết khi gặp `database is locked` (**đã sửa `#49`**; xem `docs/heldout-report-ai-operator-ollama-20261214.md`).
- Người thao tác là AI agent, không phải người. Chốt `2026-12-14`: nghiệm thu `#28`/`#23` dựa trên replay này, không bấm lại bằng người; giới hạn ghi tại `docs/bcbv-fact-sheet.md` Mục 4.
