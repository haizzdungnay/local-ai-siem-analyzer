# Nghiệm thu Hardening Lab, Pre-Replay Runbook `#28` & Held-Out AI-Operator (`2026-12-14`)

Tài liệu ghi nhận kết quả thực hiện trên máy điều khiển lab với 3 VM lab bật đầy đủ (SIEM `:9200`/`:55000`, `victim-ubuntu` `agent_id="001"`, Kali attacker), trong phạm vi **Web-Approval-Only** (`/approvals`, `gwai/deepseek-v4.1-flash-1017`, tắt Ollama `:11434`, Telegram `#19`/`#20`, và Email `#25`). Toàn bộ IP lab thật, tài khoản nội bộ, mật khẩu, token và đường dẫn cá nhân đã được ẩn bằng placeholder hoặc dải RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).

---

## 1. Hardening Tài khoản Wazuh Indexer Chỉ Đọc & Cấu hình Local

1. **Thu hẹp quyền tài khoản Indexer trên VM SIEM (`https://<INDEXER_HOST>:9200`):**
   - Tạo role `wazuh_ai_alerts_ro` qua OpenSearch Security REST API (`201 CREATED`): chỉ cấp quyền đọc cụm tối thiểu (`cluster_monitor`, `cluster:monitor/health`, `cluster:monitor/state`, `indices:data/read/mget`, `indices:data/read/msearch`) và quyền chỉ đọc trên mẫu index `wazuh-alerts-*` (`read`, `indices:data/read/*`, `indices:monitor/*`).
   - Tạo internal user `wazuh_ai_reader` (`201 CREATED`) với mật khẩu ngẫu nhiên cục bộ và gắn `rolesmapping` `wazuh_ai_alerts_ro`.
   - Kiểm chứng quyền tối thiểu:
     - `GET /_cluster/health` → **HTTP 200** (`green`).
     - `POST /wazuh-alerts-*/_search` → **HTTP 200**.
     - `POST /wazuh-alerts-ro-check/_doc` → **HTTP 403** (`security_exception: no permissions for [indices:data/write/index]`).
     - `GET /_plugins/_security/api/internalusers` → **HTTP 403** (`FORBIDDEN`).
2. **Cập nhật `ai_module/config.yaml` cục bộ (gitignored, giữ mặc định fail-closed):**
   - Chuyển `wazuh_indexer.user` sang `wazuh_ai_reader`.
   - Bổ sung `"data.dstuser"` vào `extractor.fields`.
   - Giữ tắt `remediation.enabled`, `operator_auth.enabled`, `investigation.enabled`.
3. **Kiểm chứng đọc-only với `wazuh_ai_reader`:**
   - `python scripts/lab_preflight_check.py --timeout 5` → **PASS** (Gateway `HTTP 200`, Indexer `:9200` `green`, Manager `:55000` JWT OK, `agent_id="001"` Ubuntu `active`).
   - `InvestigationService.execute_tool(req, "query_ssh_failures", ...)` trên Indexer `:9200` → **PASS**.

---

## 2. Pre-Replay Checklist Mục 5 Runbook `#28` trên Lab Thật

Khởi chạy dashboard cô lập tạm trên `http://127.0.0.1:8766` (SQLite scratch riêng, `start_runtime=True`, `operator_auth.enabled: true`, `remediation.enabled: true`, `execution_mode: "wazuh_active_response"`, `allowed_live_agent_ids: ["001"]`, `endpoint_probe.mode: "ssh_observe"` + `traffic_probe` từ `<KALI_IP>`, `rag.enabled: false`, tắt thông báo ngoài).

| Ca kiểm chứng (Mục 5 `release-runbook-mvp.md`) | Kết quả | Chi tiết quan sát được (100% Sanitized) |
|---|---|---|
| **Sai người / sai quyền (`403`, `0` dispatch)** | PASS | `soc-viewer` gọi `/review` & `/confirm` → `403`; `soc-reviewer` gọi `/confirm` → `403`; `soc-admin` bấm `/review` tạo challenge rồi `soc-approver-2` dùng challenge đó gọi `/confirm` → `403`, `0` execution được tạo. |
| **Đổi kế hoạch / hash cũ (`409 plan_hash_mismatch`) & Supersede** | PASS | Confirm với `expected_plan_sha256` sai → `409 plan_hash_mismatch` (`0` dispatch). Nộp plan v2 cùng `request_id` → plan v1 tự chuyển `superseded` và challenge cũ bị thu hồi. |
| **Duplicate confirm (`409`) & Live AR qua `RemediationExecutorLoop`** | PASS | Confirm lặp trên plan v2 đã duyệt → `409` (`0` execution thứ 2). Execution hợp lệ được `RemediationExecutorLoop` tự dispatch qua `WazuhBlockIpAdapter` → `status="succeeded"` (`blocked_traffic=true`, `admin_reachable=true`) và `/cleanup` → `completed`. |
| **Hardening hàng đợi trên runtime thật (`execution_permanently_refused`)** | PASS | Bản ghi `queued` mang lỗi bất biến `plan_hash_mismatch` được `RemediationExecutorLoop` chuyển ra khỏi `'queued'` sang `status="failed"` (`error_code="plan_hash_mismatch"`) kèm sự kiện `execution_permanently_refused` trên Immutable Ledger. |
| **State drift (`paused_for_reapproval`)** | PASS | Khi `inventory_revision` thay đổi giữa lúc duyệt và lúc thực thi (`rev-1` → `rev-2`), `RemediationWorker` dừng ở `paused_for_reapproval` (`inventory_state_drift`), `0` dispatch. |
| **Retention prune & Backup/Restore (`recovery_required=1` → `reconcile`)** | PASS | `POST /api/maintenance/prune` xóa `1` job terminal cũ trong khi giữ nguyên open plan `awaiting_review` và toàn bộ bảng remediation. `POST /api/maintenance/backup` → `POST /api/maintenance/restore` làm cookie cũ trả `401`, kích hoạt `recovery_required=True`; đăng nhập lại + Step-Up Reauth → `POST /api/remediation/recovery/reconcile` trả `200` (`recovery_required=False`). |
| **Dọn sạch hậu replay** | PASS | Đóng server `127.0.0.1:8766`, xác nhận `iptables -S INPUT` trên `victim-ubuntu` là `-P INPUT ACCEPT`, và hash `ai_module/config.yaml` cục bộ nguyên vẹn. |

---

## 3. Thực nghiệm Held-Out `H01`–`H04` × 3 Nhánh do AI Agent Thao Tác (`/approvals` + Live AR)

- **Manifest đóng băng tiền/hậu:** [manifest-20261214T035528Z.json](../eval/manifests/manifest-20261214T035528Z.json) (`manifest_sha256=5d7c4932ebd46b516739ddda4e27492ba646b8c70689aceebf5b40d85f1ee0b6`): **`FREEZE OK: không có drift`** cả trước và sau lượt đo.
- **Dữ liệu & Báo cáo tổng hợp (`data_origin="live_lab_ai_operator"`):**
  - JSON: [heldout-study-ai-operator-deepseek-20261214.json](../eval/heldout-study-ai-operator-deepseek-20261214.json)
  - Báo cáo Markdown: [heldout-report-ai-operator-deepseek-20261214.md](heldout-report-ai-operator-deepseek-20261214.md)
  - Đã kiểm chứng fail-closed: `study_metrics.py --require-live-ai-operator` PASS, trong khi `--require-live` từ chối (`exit 1`) để bảo toàn ranh giới với số liệu người vận hành thật (`#27`).

---

## 4. Replay độc lập Runbook `#28` Mục 5 (Reviewer thứ 2, máy lab Trung Nguyên)

Thực hiện trên lab thứ 2 (máy Trung Nguyên, SIEM `:9200`/`:55000`, `victim-ubuntu` `agent_id="001"`, Kali `<KALI_IP>`), HEAD `112394e`, phạm vi **Web-Approval-Only**, do AI operator thao tác (không phải người).

1. **Chuẩn bị:** cây Git tracked sạch; baseline Git fail-closed (`remediation.enabled: false`, `execution_mode: "fake_dry_run"`, `operator_auth.enabled: false`, `investigation.enabled: false`). Manager lab này ban đầu **chưa** có script AR; đã cài theo Mục 3: script `/var/ossec/active-response/bin/wazuh-active-response-block-ip-temp` (`0750 root:wazuh`, `sha256sum` trên victim khớp `9efe0c8cdbf66f71dfe35ec6e2d9d06ec6081533a7f44d475eb0d836bbb13559`), `protected_ips.conf` (Manager/Indexer, máy quản trị, gateway, DNS), timer `wazuh-ai-rem-cleanup.timer` 30s, khóa SSH máy điều khiển cho `ssh_observe` (giới hạn nguồn máy quản trị). Wazuh `4.9.0` dùng tiền tố `!` nên **không** cần khai báo `<command>` trên Manager.
2. **Dashboard tạm** `127.0.0.1:8766` (SQLite scratch, config scratch ngoài repo): `operator_auth`/`remediation` bật tạm, `execution_mode: "wazuh_active_response"`, `allowed_live_agent_ids: ["001"]`, `endpoint_probe.mode: "ssh_observe"` + `traffic_probe` từ `<KALI_IP>`, tắt thông báo ngoài. Operator test sinh ngẫu nhiên (`soc-admin`/approver, `soc-viewer`, `soc-reviewer`, `soc-approver-2`).

| Ca kiểm chứng (Mục 5) | Kết quả | Quan sát (100% Sanitized) |
|---|---|---|
| **Luồng chính E2E** (SSH thật → Evidence → UI 2 bước + Step-Up → Block verified → Rollback verified) | PASS | Kali bắn 6 lần SSH sai mật khẩu vào `root` → Indexer ingest → `InvestigationService` snapshot `complete` → `plan-78a0bb7ff3f93eb7-v1` (TTL `60s`) duyệt trên **UI `/approvals`** (built-in browser: Xem chi tiết → Bước 1 Review → Step-Up → Bước 2 Confirm) → `RemediationExecutorLoop` dispatch `exec-0cddffd69b2f4b36`: `status="succeeded"`, `effect_verified=true`, `simulated=false`, `rule_present`/`owner_match`/`blocked_traffic`/`admin_reachable` = `true`, `containment_only=true`, `eradication_not_proven=true`; Kali TCP:22 `TimeoutError`, SSH quản trị thông. Hết TTL: `cleanup_status="completed"` (`owned_rule_removed_and_verified`), `iptables -S INPUT` → `-P INPUT ACCEPT`, Kali `CONNECTED`. |
| **Evidence cũ (fail-closed)** | PASS (phát hiện) | Lượt E2E đầu (`plan-04155477af060c3e-v1`) Confirm sau `85s` kể từ lúc tạo plan → worker dừng `paused_for_reapproval` (`evidence_stale`), `0` dispatch. Ngưỡng `max_evidence_age_seconds=60` cố định trong `RemediationWorker` (không cấu hình qua `config.yaml`) — người duyệt phải hoàn tất 2 bước trong `60s` sau khi plan được tạo. Đã sửa ở `#47`, replay lại tại Mục 5. |
| **Reject** | PASS | Reject ở Bước 1 và sau Review (Bước 2) → `200`, `plan.status="rejected"`, `0` execution, `0` rule. |
| **Expiry** | PASS | Plan `plan_ttl_seconds=60`, Review rồi chờ quá `expires_at` → Confirm `409` ("Plan đã hết hạn trước khi confirm"), `plan.status="expired"`, `0` dispatch. |
| **Sai người / sai quyền** | PASS | `soc-viewer` Review/Confirm → `403`; `soc-reviewer` Confirm → `403`; `soc-approver-2` dùng challenge của `soc-admin` → `403`; `0` execution, `0` rule. |
| **Đổi kế hoạch / hash cũ** | PASS | Confirm với `expected_plan_sha256` sai → `409`; nộp v2 cùng `request_id` → v1 `superseded`, Confirm v1 → `409`; `0` dispatch. |
| **Sửa scope sau duyệt** | PASS | `inventory_revision` đổi `rev-1` → `rev-2` giữa duyệt và thực thi → `paused_for_reapproval` (`inventory_state_drift`), `dispatched_at=null`, `0` rule. |
| **Duplicate / race** | PASS | 6 Confirm song song cùng challenge → `1×200` + `5×409`; Confirm lặp → `409`; đúng `1` execution `succeeded` và `1` rule `iptables` cho handle (live). |
| **Crash / timeout** | PASS | Chèn `ReadTimeout` **sau** khi `PUT /active-response` thật đã gửi → `status="uncertain"` (`dispatch_uncertain:ReadTimeout`, `attempt_count=1`, không retry mù) → `POST /reconcile` (`force=false`) quan sát `--observe` → `succeeded` (`reconciled_applied`, Kali DROP thật, admin thông) → `POST /cleanup` → `completed`, `-P INPUT ACCEPT`, Kali `CONNECTED`. |
| **Retention prune & backup/restore** | PASS | Prune xóa đúng `1` job terminal cũ; open plan giữ `awaiting_review`; số dòng `remediation_plans`/`executions`/`resource_locks`/`dispatch_journal` không đổi. Backup → Restore: cookie cũ `401`, `recovery_required=true`; đăng nhập lại + Step-Up → `POST /api/remediation/recovery/reconcile` `200` → `recovery_required=false`. |
| **Dọn sạch** | PASS | Dừng dashboard tạm, `iptables -S INPUT` victim `-P INPUT ACCEPT`, `ai_module/config.yaml` cục bộ không đổi. |

- **Cách chạy các ca lỗi:** RBAC/reject/expiry/hash/race/retention qua HTTP API trên runtime `:8766`; drift và timeout chạy in-process (`create_app(start_runtime=False)`, DB scratch riêng) để chèn lỗi đúng thời điểm, vẫn gọi live AR thật.
- **Phát hiện phụ:** nộp plan trùng cặp `(request_id, plan_version)` trả `HTTP 500` (`sqlite3.IntegrityError: UNIQUE constraint failed`) thay vì `409` có mã lỗi; vẫn fail-closed (không tạo plan). Đã sửa ở `#48`, kiểm chứng tại Mục 6.

---

## 5. Replay ca Evidence cũ sau khi sửa `#47` (`2026-12-14`)

Thực hiện trên cùng lab (máy Trung Nguyên), HEAD `83104f0` + bản sửa `#47` chưa commit, do AI operator thao tác qua **UI `/approvals`** (built-in browser). Dashboard tạm `127.0.0.1:8766`, DB và config scratch ngoài repo, `execution_mode: "wazuh_active_response"`, `allowed_live_agent_ids: ["001"]`, `endpoint_probe.mode: "ssh_observe"` + `traffic_probe` từ `<KALI_IP>`, **`remediation.max_evidence_age_seconds: 120`** (giá trị lab, mặc định repo vẫn `60`). Mỗi ca: Kali bắn 6 lần SSH sai mật khẩu vào `root` → Indexer ingest → `InvestigationService` snapshot `complete` → nộp plan (TTL block `60s`).

| Ca | Kết quả | Quan sát (100% Sanitized) |
|---|---|---|
| **A — Duyệt chậm nhưng còn hạn** (evidence quá ngưỡng cũ `60s`, dưới ngưỡng mới `120s`) | PASS | `plan-5bbff37cb1e7284d-v1`: dòng **Độ tươi evidence** đếm ngược (`Còn 84s …`), đổi sang cảnh báo vàng khi gần hết hạn (`Còn 28s … sắp hết hạn`). Review lúc evidence `108s`, Confirm lúc `116s` → `exec-e9f80ae9f187459d` `succeeded`, `simulated=false`, verify `rule_present`/`owner_match`/`blocked_traffic`/`admin_reachable`/`containment_only`/`eradication_not_proven` đều `true`; Kali TCP `22` timeout khi đang chặn. Hết TTL → `cleanup_status="completed"`, `--observe` `absent`, Kali `CONNECTED` lại. Trước `#47` ca này sẽ bị `evidence_stale`. |
| **B — Quá ngưỡng mới** (fail-closed) | PASS | `plan-b738dfcf35ed4eac-v1`: dòng **Độ tươi evidence** chuyển đỏ `Đã quá hạn (ngưỡng 120s)…` trong khi plan còn `awaiting_review`. Review + Confirm → `exec-63decd8c32d34dc2` `paused_for_reapproval` (`evidence_stale`, journal `age_seconds=143`, `max_age_seconds=120`), `attempt_count=1`, `dispatched_at=null`, `cleanup_status="not_needed"`, `0` rule. UI hiển thị thông báo execution dừng vì evidence cũ, hướng dẫn điều tra lại và nộp `plan_version` mới (tiếng Việt và tiếng Anh). |
| **Runtime health** (`#49`) | PASS | `GET /api/runtime/health` trên runtime tạm → `200`, `status="ok"`, 3 loop `alive`, `0` lỗi trong suốt lượt replay. |
| **Dọn sạch** | PASS | Dừng dashboard tạm, `iptables -S INPUT` victim `-P INPUT ACCEPT`, `ai_module/config.yaml` cục bộ không đổi. |

- **Phát hiện phụ (chưa sửa, ngoài phạm vi `#47`):** phần trình bày plan luôn ghi `DRY-RUN GIẢ LẬP (R2)` kể cả khi `execution_mode="wazuh_active_response"` (`ai_module/remediation_planner.py`, `execution_mode_notice`); hành vi thực thi đúng chế độ live.

---

## 6. Kiểm chứng `#48` — Nộp plan trùng `(request_id, plan_version)` trên runtime thật (`2026-12-14`)

Dashboard tạm `127.0.0.1:8766` (waitress, DB và config scratch ngoài repo, `wazuh_active_response`), HEAD `636e198` + bản sửa `#48` chưa commit, thao tác bằng HTTP API (AI operator). Evidence lấy lại từ cửa sổ alert SSH thật của Mục 5 qua Indexer `:9200` (snapshot `complete`), không bắn tấn công mới.

| Bước | Kết quả | Quan sát (100% Sanitized) |
|---|---|---|
| Nộp `v1` rồi Review | PASS | `201`, `plan-489da4d9326d3adf-v1` → `awaiting_confirmation`, có challenge. |
| Nộp lại `v1` (nội dung khác) | PASS | `409`, `code="plan_version_conflict"`, thông báo nêu plan đang giữ `v1` và gợi ý `plan_version 2`. `v1` vẫn `awaiting_confirmation`, challenge vẫn còn (trước đây: `HTTP 500` và không có mã lỗi). |
| Nộp `v2` | PASS | `201`, `plan-601f20958b76ec25-v2`; `v1` chuyển `superseded` như thiết kế. |
| Nộp lại `v2` | PASS | `409 plan_version_conflict`, gợi ý `plan_version 3`. |
| Dọn sạch | PASS | Reject `v2` → `200`; `0` execution; log server không có lỗi; victim `iptables -S INPUT` `-P INPUT ACCEPT`; dashboard tạm đã dừng. |

## 7. Kiểm chứng `#51` — Root key từ nguồn quản trị, wrapper `env`, `5403`, `num_ctx` 32k (`2026-12-14`)

Chạy in-process trên code HEAD `a10f310` + bản sửa `#51` chưa commit; `qwen2.5:7b` (`temperature=0`) + RAG, Ollama máy điều khiển (GPU 16 GB → `num_ctx` hiệu lực `32768`); alert đọc từ Indexer `:9200`, không remediation, không bắn tấn công mới (trừ 1 lệnh `sudo` lành tính ở dòng "Wrapper `env`"). Config scratch ngoài repo: `playbooks.trusted_admin_sources` = IP máy điều khiển (`/32`, đúng nguồn của `5715` root trong `H04`). Script và kết quả đầy đủ ở thư mục scratch.

| Ca | Trước (`#27` đóng băng / code cũ) | Sau `#51` | Quan sát (100% Sanitized) |
|---|---|---|---|
| `H01` attack (user không tồn tại) | `medium`, MITRE `T1110, T1110.001` | `medium`, MITRE `T1110, T1110.001` | Nhánh, sàn, MITRE không đổi; `citation`/`contradiction` `clean`. |
| `H02` attack (root, sai mật khẩu) | `medium` (sàn `B3_guessing_no_success`), `T1110.001` | `medium` (sàn giữ nguyên), `T1110.001` | Không hụt ca attack; 3 bộ kiểm `clean`. |
| `H03` benign (SSH user thường) | `low` | `low` | Không đổi. |
| `H04` benign (root key + `sudo cat`) | `medium` (sàn `B2_sensitive_account` từ `5715` root) | **`low`** (model `low`, không sàn) | `5715` → `B_unknown`, `exempted_branches=["B2_sensitive_account"]`; `5403` nay có playbook (alias `5402`) → `B_unknown`, không MITRE; `overclaim_check` `not_applicable`, `citation`/`contradiction` `clean`. Không khai báo nguồn quản trị → vẫn `B2` + sàn `medium` như cũ. |
| Wrapper `env` (alert thật, `sudo /usr/bin/env bash -c true` qua root key) | `5402` → `B_unknown`, không MITRE | `5402` → `B2_unusual_sudo_command_or_context`, `T1548.003, T1059.004` | Chấm tất định trên alert Indexer (không gọi LLM). `5715` root cùng cửa sổ vẫn `B2` vì chấm với config mặc định (không có nguồn quản trị). |
| Cửa sổ noise `01/12` 12:47–13:52 (giờ victim; 174 alert / 95 nhóm, development) | `num_ctx` 16384: `15/95` nhóm, `29/174` alert (`#313`: bỏ `80` nhóm) | `num_ctx` 32768: **`95/95` nhóm, `174/174` alert**, `0` nhóm bị bỏ | A/B cùng code, chỉ đổi `num_ctx`: 16k → `medium`/75, `prompt_eval_count` 11.882, 21,8 s; 32k → **`high`/85**, `prompt_eval_count` 25.038, `num_predict` 4096, 26,2 s. Sàn (`medium`, `550`/`5402` B2) và MITRE sau mapper giống nhau ở cả hai. `citation_check` `flagged` ở cả hai (`missed_priority` 6); riêng 32k thêm 5 `entity_mismatch` (đường dẫn `/etc/...` trích sai fact) và 3 `term_errors` (`attribute`). |

- Regression tất định (code cũ HEAD vs code mới, không LLM): `403` ca eval (`eval/cases` 33 + `eval/stratified_370` 370) không đổi nhánh/sàn/MITRE; 4 cửa sổ held-out chỉ khác `H04` có thêm nhóm `5403:B_unknown`.
- Đánh đổi `num_ctx` 32k: phủ đủ cửa sổ lớn nhưng ở cửa sổ noise toàn hoạt động quản trị, model nâng severity từ `medium` lên `high` (dương giả mạnh hơn ở mức model, N=1). Không đổi luật sàn. `ai_module/config.yaml` cục bộ vẫn `num_ctx: 16384` nên dashboard đang chạy giữ hành vi cũ cho đến khi tăng giá trị này.

## 8. Kiểm chứng `#52` — `timings_ms.investigation` của job cửa sổ (`2026-12-14`)

Chạy job cửa sổ qua `DashboardRuntime` thật (in-process, DB scratch riêng ngoài repo), HEAD `3e1ed3a` + bản sửa `#52` chưa commit, profile held-out (`investigation.enabled: true`, pilot `5715`/`5760`, `qwen2.5:7b` + RAG). Alert đọc từ Indexer `:9200` cho đúng cửa sổ `H02`/`H03`/`H04` của Mục 3; không remediation, không sinh sự kiện mới. Số liệu lấy từ báo cáo export `v1` (`metrics.window_analysis`).

| Cửa sổ | Job | `investigation` (ms) | Target (`duration_ms`) | `prompt` (ms) | `model` (ms) | `analysis` (ms) |
|---|---|---|---|---|---|---|
| `H02` | `succeeded` | `251.2` | `5760` `evidence_complete`, 4 truy vấn, `246.5` | `173.5` | `11138.7` | `17485.8` |
| `H03` | `succeeded` | `206.3` | `5715` `evidence_complete`, 4 truy vấn, `202.3` | `9.5` | `4519.8` | `5455.6` |
| `H04` | `partial` (`rag_context_incomplete`, như vòng đo) | `212.6` | `5715` `evidence_complete`, 4 truy vấn, `208.9` | `14.8` | `5748.0` | `6657.4` |

- Tổng `duration_ms` các target ≤ `timings_ms.investigation` (phần chênh là chọn target và dựng bundle). `prompt` không còn gồm thời gian điều tra.
- Cửa sổ không có target điều tra, hoặc tắt investigation: khóa `investigation` vẫn có trong `timings_ms`, giá trị `null`.
