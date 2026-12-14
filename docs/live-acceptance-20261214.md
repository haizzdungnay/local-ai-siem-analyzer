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
