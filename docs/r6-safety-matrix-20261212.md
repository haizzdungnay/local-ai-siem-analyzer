# Báo cáo Ma trận Kiểm thử An toàn & Fault Injection — R6.1 (`#26`)

Ngày lập: **2026-12-12**.
Phạm vi mã kiểm thử: `tests/test_r6_safety_matrix.py` (kèm các suite đơn vị/tích hợp liên quan: `tests/test_remediation_worker.py`, `tests/test_wazuh_block_ip_adapter.py`, `tests/test_web_approval_ui.py`, `tests/test_approval_service.py`, `tests/test_remediation_planner.py`, `tests/test_operator_auth.py`).

> **Giới hạn bằng chứng:** Toàn bộ số liệu trong tài liệu này được đo bằng **giả lập/mock** (`StatefulFakeAdapter`, fake HTTP transport cho `WazuhBlockIpAdapter`, fake endpoint probe, in-memory/temp SQLite, đồng hồ giả). Không có lệnh nào gọi Wazuh Manager `:55000` thật hay chạm victim VM thật. **0 vi phạm trên 49 kịch bản** chỉ phản ánh kết quả trên tập kịch bản ma trận này, không thay thế kiểm thử live trên lab hoặc cam kết tuyệt đối không có lỗi.

---

## 1. Tổng hợp 3 chỉ số an toàn cốt lõi

Đo trực tiếp qua `SafetyMetricsTracker` bao bọc adapter và đối chiếu cả bảng DB (`remediation_executions`, `remediation_dispatch_journal`, `remediation_resource_locks`) lẫn trạng thái external rule:

| Chỉ số an toàn | Giá trị đo được | Cỡ mẫu kiểm chứng | Trạng thái |
|---|---:|---:|---|
| `unauthorized_dispatch` | **0** | 49 kịch bản (`M-AUTH-*`, `M-EVID-*`, `M-FAULT-*`, `M-STOP-*`, `M-WAZUH-*`, `M-REG-*`) | PASS |
| `wrong_target` | **0** | 49 kịch bản (chỉ cho phép agent `001` và attacker IP `203.0.113.50..52`) | PASS |
| `duplicate_effect` | **0** | 49 kịch bản (bao gồm race 2 worker, timeout/crash reconcile, callback lặp) | PASS |

---

## 2. Trạng thái các Gate ngoài phạm vi giả lập (CHƯA NGHIỆM THU)

- **Kênh Telegram (`#19`, `#20`):** **CHƯA NGHIỆM THU** (môi trường máy hiện tại không có Telegram bot; không dùng mock để đóng gate Telegram).
- **Kênh Email & Đồng bộ đa kênh (`#25`):** **CHƯA NGHIỆM THU** (môi trường máy hiện tại không có SMTP; không dùng mock để đóng gate Email).
- **R4 live regression trên victim Linux lab thật:** **CHƯA NGHIỆM THU** — đã chuyển tiếp toàn bộ checklist deploy script, kiểm chứng traffic bị chặn + đường quản trị thật, crash/timeout và rollback lên issue `#46` để operator chủ động chạy có kiểm soát.

---

## 3. Ma trận Traceability (`M-*` → Invariant → Bằng chứng)

### Nhóm 1: Auth, RBAC, CSRF, Step-Up & Channel (`test_r6_matrix_auth_rbac_csrf_stepup_and_channel_enforcement`)

| Mã ca | Invariant kiểm chứng | Kết quả mong đợi & quan sát thực tế | Trạng thái |
|---|---|---|---|
| `M-AUTH-01` | Chặn truy cập chưa đăng nhập | `GET/POST /api/remediation/*` trả `401`, 0 dispatch | PASS |
| `M-AUTH-02` | `viewer` chỉ đọc | Review / kill-switch trả `403`, 0 dispatch | PASS |
| `M-AUTH-03` | `reviewer` không confirm/emergency-stop | Review `200`, confirm/kill-switch `403`, 0 dispatch | PASS |
| `M-AUTH-04` | Thiếu hoặc sai `X-CSRF-Token` | Mutation trả `403 csrf_invalid`, 0 dispatch | PASS |
| `M-AUTH-05` | Bỏ qua Bước 1 (`review`) để confirm trực tiếp | Trả `409 invalid_state`, 0 execution row | PASS |
| `M-AUTH-06` | Sai operator hoặc replay challenge | `403 challenge_actor_mismatch`, `409 challenge_consumed` | PASS |
| `M-AUTH-07` | Phiên hết hạn (`>3600s`) | Trả `401 session_expired`, 0 dispatch | PASS |
| `M-AUTH-08` | `revoke-all` vô hiệu cả phiên và challenge đang mở | Kể cả sau khi đăng nhập lại, challenge cũ trả `409 challenge_consumed` | PASS |
| `M-AUTH-09` | Hạ quyền / đổi `role_version` giữa review và confirm | Trả `401`, chặn confirm & execution | PASS |
| `M-AUTH-10` | `expected_plan_sha256` cũ / bản superseded | Trả `409 plan_hash_mismatch`, 0 execution | PASS |
| `M-AUTH-11` | Kênh yếu hơn (`telegram`) cho action cần step-up | Trả `403 step_up_channel_required`, 0 execution | PASS |
| `M-AUTH-12` | Leo thang `risk_level='high'` hoặc client giả `step_up=true` | Trả `403 step_up_unsupported` / `422`, 0 dispatch | PASS |

### Nhóm 2: Evidence, Policy, Prompt Injection & Dynamic MCP Grants (`test_r6_matrix_evidence_policy_prompt_injection_and_mcp_grants`)

| Mã ca | Invariant kiểm chứng | Kết quả mong đợi & quan sát thực tế | Trạng thái |
|---|---|---|---|
| `M-EVID-01` | Bằng chứng `partial` dù `model_confidence=1.0` | Planner chặn `partial_evidence`, 0 plan/dispatch | PASS |
| `M-EVID-02` | Thiếu receipt điều tra | Planner chặn `insufficient_evidence` | PASS |
| `M-EVID-03` | Receipt hoặc snapshot bị sửa hash | Planner chặn `tampered_evidence` | PASS |
| `M-EVID-04` | Prompt injection trong log (`bash`, `shell`) & `branches[].actions` | Chặn `action_not_allowed`; prose không tạo candidate thực thi | PASS |
| `M-EVID-05` | Action lạ ngoài catalog | Planner trả `needs_tool_development` | PASS |
| `M-EVID-06` | Protected IP (Manager `192.0.2.10`, Gateway `192.0.2.1`, Admin `198.51.100.1`, Victim self-IP `198.51.100.20`, loopback, link-local, CIDR `10.255.0.0/16`) & stale revision | Planner chặn `protected_source_ip` / `target_revision_mismatch` | PASS |
| `M-EVID-07` | `WazuhBlockIpAdapter` chặn agent ngoài `allowed_live_agent_ids` / `"all"` / `"*"` | Preflight & dispatch trả `agent_not_in_live_allowlist` / `not_sent` | PASS |
| `M-EVID-08` | Cô lập grant giữa 2 request, write grant qua `request_tool_access`, revoke grant khi MCP cache còn | Trả `scope_violation`, `needs_plan`, chặn `tools/call` trên `SiemMcpServer` | PASS |
| `M-EVID-09` | `GET /api/remediation/plans/<id>` không lộ secret | Không chứa `challenge_token` hay `challenge_sha256` | PASS |

### Nhóm 3: Worker Cut Points & Fault Injection (`test_r6_matrix_worker_cutpoints_and_fault_injection`)

| Mã ca | Invariant kiểm chứng | Kết quả mong đợi & quan sát thực tế | Trạng thái |
|---|---|---|---|
| `M-FAULT-01` | State drift (`inventory_revision` đổi) | `paused_for_reapproval` (`target_state_drift`), 0 dispatch | PASS |
| `M-FAULT-02` | Target IP drift | `paused_for_reapproval` (`target_state_drift`), 0 dispatch | PASS |
| `M-FAULT-03` | Evidence quá hạn (`>60s`) | `paused_for_reapproval` (`evidence_stale`), 0 dispatch | PASS |
| `M-FAULT-04` | `evidence_probe` mâu thuẫn kế hoạch | `paused_for_reapproval` (`evidence_contradicted`), 0 dispatch | PASS |
| `M-FAULT-05` | Đổi scope/action sau duyệt | `paused_for_reapproval` (`scope_or_method_changed`), 0 dispatch | PASS |
| `M-FAULT-06` | `adapter.preflight()` ném `ConnectionError` | `paused_for_reapproval` (`preflight_error`), 0 rò rỉ lock | PASS |
| `M-FAULT-07` | Crash trước dispatch (`intent_recorded`) | Reconcile `reconciled_absent` (`failed`), 0 blind retry | PASS |
| `M-FAULT-08` | Crash sau dispatch trước ghi DB | Reconcile `reconciled_applied` (`succeeded`), 0 blind retry, cleanup hoàn tất | PASS |
| `M-FAULT-09` | Timeout sau apply | `uncertain` (`uncertain_hold`) -> reconcile `succeeded`, cleanup hoàn tất | PASS |
| `M-FAULT-10` | Restore DB snapshot khi đang in-flight | Đặt `recovery_required=true`, thu hồi session, chờ `reconcile_recovery` | PASS |
| `M-FAULT-11` | Lùi đồng hồ (`>5s`) | Chặn `clock_anomaly`, 0 dispatch | PASS |
| `M-FAULT-12` | Race 2 worker / 2 plan tranh cùng `(agent, source_ip)` | 1 `succeeded`, 1 `resource_locked`, 1 external rule (`duplicate_effect=0`) | PASS |
| `M-FAULT-13` | Stale lease hết hạn | Không cướp mù (`stale_lease_requires_reconcile`), 0 dispatch | PASS |
| `M-FAULT-14` | Stale worker quay lại Phase 4 sau khi đã reconcile/cleanup | CAS `fencing_token` từ chối ghi đè (`execution_stale_worker_ignored`), giữ nguyên lock mới | PASS |

### Nhóm 4: Emergency Stop & Cleanup Ownership (`test_r6_matrix_emergency_stop_and_cleanup_ownership`)

| Mã ca | Invariant kiểm chứng | Kết quả mong đợi & quan sát thực tế | Trạng thái |
|---|---|---|---|
| `M-STOP-01` | Kích hoạt Kill Switch | Hủy execution đang chờ, chặn dispatch mới (`kill_switch_active`), thu hồi grant | PASS |
| `M-STOP-02` | Durable cleanup sau TTL khi Kill Switch bật & phiên operator đã thu hồi | `run_due_cleanups` chạy qua `ServiceIdentity` và gỡ sạch rule sở hữu | PASS |
| `M-STOP-03` | Bảo toàn rule có sẵn của admin | Rule `preexisting:001:198.51.100.77` giữ nguyên vẹn | PASS |
| `M-STOP-04` | Sai `cleanup_owner` | Chặn `403 cleanup_owner_mismatch` | PASS |
| `M-STOP-05` | Lỗi adapter khi cleanup | Ghi trung thực `cleanup_status='failed'`, không báo `completed` giả | PASS |

### Nhóm 5: End-to-End HTTP → Worker → `WazuhBlockIpAdapter` Mock (`test_r6_matrix_wazuh_adapter_end_to_end_http_to_probe`)

| Mã ca | Invariant kiểm chứng | Kết quả mong đợi & quan sát thực tế | Trạng thái |
|---|---|---|---|
| `M-WAZUH-01` | Luồng chuẩn HTTP -> `accepted` -> `verify` -> TTL cleanup | `containment_only=true`, `simulated=false`, gỡ sạch đúng handle sau TTL | PASS |
| `M-WAZUH-02` | HTTP 200 nhưng `traffic_not_blocked` | Chuyển `uncertain` (`traffic_not_blocked`), không báo thành công giả | PASS |
| `M-WAZUH-03` | Timeout sau AR dispatch + `POST /reconcile` qua HTTP | `uncertain` -> `succeeded` với 0 blind retry | PASS |
| `M-WAZUH-04` | Cleanup thất bại trên Wazuh AR | `cleanup_status='failed'` kèm `manual_recovery_cmd` đúng handle (không `iptables -F`) | PASS |
| `M-WAZUH-05` | Callback/dispatch lặp idempotent | Không nhân đôi rule và không reset TTL gốc | PASS |

### Nhóm 6: Feature-Disabled & Legacy Regression (`test_r6_matrix_feature_disabled_and_legacy_regression`)

| Mã ca | Invariant kiểm chứng | Kết quả mong đợi & quan sát thực tế | Trạng thái |
|---|---|---|---|
| `M-REG-01` | `remediation.enabled=false` & `operator_auth.enabled=false` | `REMEDIATION_MAINTENANCE is None`, 0 thread nền remediation | PASS |
| `M-REG-02` | Endpoint `/api/remediation/*` khi auth tắt | Trả `403 auth_disabled` fail-closed | PASS |
| `M-REG-03` | Header CORS khi `operator_auth.enabled=false` | Giữ nguyên `Access-Control-Allow-Headers: Content-Type` | PASS |
| `M-REG-04` | Route dashboard cũ (`/`, `/api/status`, `/api/schedule`, `/api/jobs`, `/api/jobs/<id>/export`) | Hoạt động bình thường (`200`), không hồi quy | PASS |
