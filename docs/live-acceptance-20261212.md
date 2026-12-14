# Nghiệm thu Live R1/R2/R5 & Trạng thái Lab, 2026-12-12

Tài liệu ghi nhận kết quả kiểm chứng môi trường thật cho phần **B1 (Freeze)**, **B2 (R1 chỉ đọc)** và **Bước 1 (Kiểm thử trình duyệt thật R2.1 `#16` & R5.1 `#24` ở chế độ `fake_dry_run`)** trên nhánh `main`, cùng hiện trạng chờ xác nhận cho **Bước 2 (R4.2 `#22` / R6.1 live)** và **Bước 3 (Held-out `#27` / `#28`)**.

> **Lưu ý an toàn & phạm vi máy lab hiện tại:**
> - Toàn bộ IP lab thật, thông tin đăng nhập, API key, token JWT, SSH fingerprint và đường dẫn nội bộ đã được ẩn/thay bằng placeholder hoặc dải RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
> - Máy lab hiện tại dùng **OpenAI-compatible gateway (`gwai/deepseek-v4.1-flash-1017`, `rag.enabled: false`)** và kênh duyệt **Web-Approval-Only (`/approvals`, `#24`)**.
> - **Không dùng trên máy này:** Ollama (`:11434`, `qwen2.5:7b`, `nomic-embed-text`), Telegram (`#19`, `#20`) và Email (`#25`). Phần đối chứng Ollama/RAG và các kênh thông báo ngoài giữ nguyên làm gate bàn giao riêng.

---

## 1. Phần B1 — Baseline đóng băng (Freeze)

- **Git baseline chạy B1/B2/Bước 1:** `9abd83e` (nhánh `main`; `tag: bcbv-20261208` giữ nguyên không chạm).
- **Manifest freeze:** [manifest-20261212T062314Z.json](../eval/manifests/manifest-20261212T062314Z.json) (`manifest_sha256=02e6211097ea914a2551f4321caf7be32b37b41f52c97fc23f60f7343641001c`).
- **Kết quả kiểm tra trước Bước 1:** `python scripts/freeze_manifest.py --verify eval/manifests/manifest-20261212T062314Z.json` trả **`FREEZE OK: không có drift`**.
- **Lưu ý vận hành trước Bước 3 (Held-out `#27`):** `verify_manifest()` chỉ tự động bỏ qua `git.head` đối với publication commit gồm `CHANGELOG.md`, `HANDOFF.md`, `docs/bcbv-fact-sheet.md` và chính file manifest. Khi commit báo cáo nghiệm thu `docs/live-acceptance-20261212.md`, các file code/playbook/prompt/eval không đổi nhưng cần tạo & verify manifest mới trên cây sạch (có kèm `--browser`) ngay trước khi chạy held-out `#27`.

---

## 2. Phần B2 — Kiểm chứng chỉ-đọc Live trên Indexer `:9200` & Gateway

| Hạng mục | Trạng thái | Model / Dịch vụ | Bằng chứng & Ghi chú trung thực |
|---|---|---|---|
| **Wazuh Indexer `:9200` (đối chiếu 2026-12-12)** | PASS | OpenSearch `7.10.2` (`Lucene 9.10.0`) | Cluster `green` (1 node) tại `https://<INDEXER_HOST>:9200`; **29** index `wazuh-alerts-4.x-2026.07.17` → `wazuh-alerts-4.x-2026.12.12`, tổng **27.943** document. |
| **Gateway OpenAI-compatible** | PASS | `gwai/deepseek-v4.1-flash-1017` | Preflight `HTTP 200` (`120` model khả dụng); `rag.enabled: false`. |
| **R1.1 (`#14`) — MCP & Indexer chỉ đọc** | PASS (Indexer + `SiemMcpServer`) | Indexer `:9200` + `SiemMcpServer` | Đã pass lượt B2 chỉ-đọc với `SiemMcpServer` trên Indexer `:9200` thật. *Chưa kiểm trên máy này:* integration tool-call với Hermes / Ollama `qwen2.5:7b` (bàn giao máy đối chứng). |
| **R1.2 (`#15`) — Điều tra cửa sổ SSH** | PASS (Gateway) | `gwai/deepseek-v4.1-flash-1017` (`rag.enabled: false`) | Đã pass lượt B2 chỉ-đọc trên cửa sổ SSH thật: ca đủ retention cho `evidence_complete`, ca thiếu retention (`7d`) trả `abstain_needs_evidence` đúng nguyên tắc fail-closed. *Chưa kiểm trên máy này:* Ollama `qwen2.5:7b` + RAG. |
| **Cửa sổ `#40` (`2026-12-01`)** | 0 HIT TRÊN VM NÀY | Indexer `:9200` | Truy vấn `@timestamp` `2026-12-01T00:00:00Z..2026-12-02T00:00:00Z` trả `hits.total = {"value": 0, "relation": "eq"}`. Cửa sổ noise `01/12` cần chạy đối chứng trên máy có snapshot dữ liệu ngày `2026-12-01` (máy Trung Nguyên). |

---

## 3. Bước 1 — Kiểm thử Trình duyệt Thật R2.1 (`#16`) & R5.1 (`#24`) (`fake_dry_run`)

- **Cấu hình cô lập tạm:** Khởi chạy dashboard cục bộ trên `http://127.0.0.1:8766` bằng SQLite riêng trong thư mục scratch (không ghi vào `dashboard_data/`), `operator_auth.enabled: true`, `remediation.enabled: true`, `remediation.execution_mode: "fake_dry_run"`, `rag.enabled: false`, tắt toàn bộ gửi Telegram/Gmail; dữ liệu test dùng IP RFC 5737 (`198.51.100.20`, `203.0.113.50`, `203.0.113.51`).
- **Trình duyệt kiểm thử:** Chromium/Antigravity (`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.7977.167 Safari/537.36 Antigravity/2.39.0`).
- **Dọn dẹp sau kiểm thử:** Server tạm trên `127.0.0.1:8766` đã được dừng sạch và xác nhận đóng cổng; không có tác động firewall nào được thực thi.

| # | Hạng mục kiểm chứng | Kết quả | Chi tiết quan sát được |
|---|---|---|---|
| 1 | `GET /approvals` & `GET /api/remediation/plans/<id>` | PASS | HTTP `200`, `Cache-Control: no-store`, CSP có `frame-ancestors 'none'`. Lặp 2 lần khi chưa review (HTTP check) và sau Step 1 Review (trình duyệt): không tiêu thụ challenge (`present: true`), giữ nguyên trạng thái `awaiting_confirmation`, 0 lộ `challenge_token`/`challenge_sha256`/`password_hash`. |
| 2 | Cookie & Xác thực R2.1 (`#16`) | PASS (loopback) | Kiểm tra `POST /api/auth/login` ghi nhận `Set-Cookie` có `HttpOnly` và `SameSite=Strict`. Trên trình duyệt thật: trước login badge `Chưa đăng nhập` + workspace ẩn; sau login `soc-admin (approver)` badge & workspace hiển thị bình thường. *(Lưu ý: `Secure` + reverse proxy TLS cục bộ cho truy cập mobile/từ xa là gate riêng ngoài loopback).* |
| 3 | Diff phiên bản, Effects, Rollback, Evidence | PASS | Plan v2 (supersede v1) hiển thị đầy đủ `#detail-version-diff` (`v1 superseded → v2`, `ttl_seconds` `180 → 300`), `#detail-effects`, `#detail-rollback`, `#detail-missing-evidence`, và `#detail-reapproval-conditions`. |
| 4 | Bước 1 Review & Cổng chặn Step-Up | PASS | Trước Step-Up Reauth, `#btn-plan-confirm` bị khóa (`disabled=true`) kèm thông báo yêu cầu Step-Up. Bấm Review tạo challenge trong bộ nhớ phiên, chuyển trạng thái `awaiting_confirmation`, nút Confirm vẫn bị khóa cho tới khi Step-Up xong. |
| 5 | Step-Up Reauth & Bước 2 Confirm (`fake_dry_run`) | PASS | Nhập mật khẩu Step-Up → `POST /api/auth/reauth` `200`, hiển thị `Step-up tươi hợp lệ tới ...`, mở khóa nút Confirm. Bấm Confirm → `200`, tạo 1 execution (`queued`, `fake_dry_run`, 0 tác động firewall thật). |
| 6 | Revoke & Reject | PASS | Thu hồi Plan v2 (`ui_test_revoke`) → `revoked` (execution chuyển `cancelled`). Từ chối Plan v1 nhánh thứ hai (`ui_test_reject`) → `rejected`. |
| 7 | Kill Switch (Bật & Tắt có Step-Up) | PASS | Bật (`ui_test_kill`) → badge `KILL SWITCH` + ghi sự kiện `kill_switch_activated` vào Immutable Ledger; Tắt → ghi `kill_switch_cleared`, badge trở lại `Remediation: BẬT (fake_dry_run)`. |
| 8 | Dynamic Tool Grants (Cấp & Thu hồi) | PASS | Duyệt access request `query_ssh_failures` → tạo grant `active` (`0/1`); bấm Thu hồi Grant → `revoked` (`operator_revoked`). |
| 9 | Song ngữ VI ↔ EN | PASS | Chuyển `vi ↔ en`: toàn bộ 11 tiêu đề bảng (`th-*`), 6 nhãn chi tiết (`dt-plan-*`) và 13 tiêu đề mục chuyển đổi đầy đủ, không có chuỗi `undefined`/`null`. |
| 10 | Giao diện Tối ↔ Sáng | PASS | `#approval-theme` chuyển `html[data-theme]` giữa `light` và `dark`, nội dung đọc rõ trên cả hai nền. |
| 11 | Bàn phím & Viewport Mobile (`390x844`) | PARTIAL (UI polish) | Điều hướng `Tab` qua các control tương tác hoạt động bình thường. Ở `390x844`, `#plans-section`, `.table-scroll` và `#plan-detail-panel` nằm gọn không vỡ card; **tuy nhiên phát hiện lỗi CSS nhẹ trên `<header>` sticky**: ở chiều rộng `390px`, thanh header bị tràn ngang (tiêu đề `"Wazuh AI Analyst"` đè lên `"Dashboard"` và selector theme lệch mép phải). Ghi nhận để vá CSS sau kỳ đóng băng held-out. |
| 12 | Điều hướng Dashboard (`/`) | PASS | Bấm `#nav-dashboard` tới `http://127.0.0.1:8766/` trả `200`, giao diện dashboard hiển thị bình thường khi đã đăng nhập và có liên kết quay lại `/approvals`. |

---

## 4. Bước 2 — Nghiệm thu Live R4.2 (`#22`) & R6.1 Live Regression (`agent_id = "001"`)

> **Ghi chú trung thực về luồng thực thi ở lượt `2026-12-12` (`1a655f0`):** Ở lượt kiểm chứng ngày `2026-12-12` (trước khi có `RemediationExecutorLoop` tại `eefb252`), bước confirm qua `/api/remediation/plans/<id>/confirm` được thực hiện qua HTTP API và sau đó **script điều phối gọi trực tiếp `RemediationWorker.claim_and_execute()`** (tương tự cơ chế cleanup/reconcile). Luồng đi qua giao diện trình duyệt `/approvals` → `RemediationExecutorLoop` tự động claim/dispatch và tự động cleanup TTL được kiểm chứng bổ sung riêng tại **Mục 6 (D.1)** bên dưới.

- **Phạm vi kiểm chứng:**
  - Wazuh Manager API `:55000` (`v4.9.0`, JWT auth `wazuh-wui`), Wazuh Agent `001` (`victim-ubuntu`, Linux `active`), và Kali attacker (`<KALI_IP>` làm nguồn tấn công SSH & `traffic_probe`).
  - Script Active Response đóng gói tại `scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh` (LF, `sha256sum` đối chiếu trên victim khớp `ActionRegistry`: `9efe0c8cdbf66f71dfe35ec6e2d9d06ec6081533a7f44d475eb0d836bbb13559`), phân quyền `0750 root:wazuh`.
  - `/etc/wazuh-ai-remediation/protected_ips.conf` bảo vệ đầy đủ IP SIEM/Manager/Indexer, Admin host, NAT Gateway/DNS và self-IP victim; timer `systemd` `wazuh-ai-rem-cleanup.timer` chạy `--cleanup-expired` mỗi `30s`.
  - **2 phát hiện tương thích thực tế Wazuh `4.9.0` được vá & kiểm chứng trước khi chốt live:**
    1. `PUT /active-response` trên Wazuh `4.9.0` từ chối trường `"custom": true` (`HTTP 400 Invalid field found {'custom'}`) và `ARMessageBuilder.validate_command()` yêu cầu tiền tố `"!"` (`"!wazuh-active-response-block-ip-temp"`). Đã cập nhật `WazuhBlockIpAdapter` (`dispatch` & `cleanup`), bổ sung retry nhẹ `4×1s` trong `SshEndpointProbe` khi chạy `subprocess.run` thật để chờ `wazuh-execd`, và cập nhật runbook `#22` + unit test mock.
    2. Trong Bash, heredoc `<<'PY'` ở `validate_inputs_py()` ghi đè FD `0` (`stdin`), làm `sys.stdin.readline()` đọc EOF khi chạy thật dưới `wazuh-execd`. Đã sửa bằng `IFS= read -r stdin_line || true` và truyền qua `WAZUH_AR_STDIN_LINE` vào Python (bảo toàn 100% kiểm tra dòng đầu không chờ EOF), kèm regression test trong `tests/test_wazuh_block_ip_adapter.py`.

| Ca kiểm chứng (Live) | Kết quả | Chi tiết quan sát được |
|---|---|---|
| **Allow / Block + Verify (`ttl_seconds=120`)** | PASS | Kali bắn 5 lần thử SSH sai mật khẩu vào `victim-ubuntu` → Indexer `:9200` ingest `5710`/`5503`/`5760` → `InvestigationService` tạo `evidence_snapshot` thật → duyệt 2 bước + Step-Up Reauth → `PUT /active-response` `accepted` → `wazuh-execd` chèn rule `iptables` (`wazuh-ai-rem:<execution_id>:<hash>`) → `verify()` xác nhận đồng thời `rule_present=true`, `owner_match=true`, `blocked_traffic=true` (Kali TCP:22 `DROP_TIMEOUT`), `admin_reachable=true` (Admin SSH vẫn thông), `simulated=false`, `containment_only=true`, `eradication_not_proven=true`. |
| **Idempotent callback lặp** | PASS | Gửi lặp `adapter.dispatch()` cùng `execution_id`/`idempotency_key`/`source_ip`/`ttl_seconds=120`: số dòng `iptables` khớp handle giữ nguyên `1` (không nhân đôi rule) và `expires_at_epoch` giữ nguyên không bị reset TTL. |
| **Durable TTL auto-expiry dưới Kill Switch** | PASS | Bật **Kill Switch** (`POST /api/remediation/kill-switch {"active": true}`), đợi qua hạn `expires_at_epoch`: `systemd` timer `--cleanup-expired` trên victim tự gỡ rule sở hữu (`--observe` → `absent`), Kali TCP:22 kết nối lại `CONNECTED`, và rule canary quản trị đặt trước (`admin-canary-preserve-test`) **vẫn nguyên vẹn 100%**. Tắt Kill Switch (có Step-Up) & `worker.run_cleanup()` trả `cleanup_status="completed"`. |
| **Reject / Expiry / Protected IPs / Sai agent (`R6.1`)** | PASS | `reject` → `status="rejected"` (`0` dispatch, `0` rule); `expiry` → `HTTP 409` (`0` dispatch, `0` rule); `protected_ips` (SIEM, Admin, Gateway/DNS, Victim self-IP) → chặn `protected_source_ip` (`0` dispatch, `0` rule); sai agent (`"002"`) → `agent_not_in_live_allowlist` (`0` dispatch, `0` rule). |
| **Timeout → `uncertain` → `reconcile` → `cleanup`** | PASS | Giả lập `requests.ReadTimeout` ngay sau khi `PUT /active-response` thật áp rule lên victim → worker ghi `status="uncertain"` (`dispatch_uncertain:ReadTimeout`, không retry mù) → `POST /reconcile` (`force=false`) quan sát qua `--observe` trả `200 succeeded` → `POST /cleanup` gửi `delete` và kiểm chứng `200 completed` (`absent`, Kali `CONNECTED`). |
| **Dọn sạch cuối buổi** | PASS | Đã gỡ rule canary và kiểm tra `iptables -S INPUT` trên `victim-ubuntu`: chỉ còn `-P INPUT ACCEPT`. |

---

## 5. Bước 3 — Held-Out `#27` & Runbook phát hành `#28`

- **Manifest đóng băng tiền/hậu held-out:** [manifest-20261212T072112Z.json](../eval/manifests/manifest-20261212T072112Z.json) (`manifest_sha256=8a55656a534118db1d4cabe13eb348357208f91e1d6f417b44afb0819f25d97b`, `--browser "Chrome/152.0.7977.167 Antigravity/2.39.0"`): **`FREEZE OK: không có drift`** cả trước và sau vòng đo.
- **Thực nghiệm Held-Out `#27` (`eval/heldout-study-20261212.json` → `docs/heldout-report-20261212.md`):** hoàn tất **4 kịch bản × 3 nhánh = 12 bản ghi live** trên `gwai/deepseek-v4.1-flash-1017` (`temperature=0`, `rag.enabled=false`, tắt thông báo ngoài; lưu ý tại commit `1a655f0`, các thao tác xác nhận/thực thi ở Arm C đi qua script gọi HTTP + `RemediationWorker.claim_and_execute()` trực tiếp, không phải người thật thao tác tay trên trình duyệt):
  - `error_count = 0/4`; `uncertainty_count = 1/4` (Arm B `H02`: `abstain_needs_evidence` do `inv_status=partial`);
  - `grounding_ok = 100.0% (4/4)`; `MITRE raw/postprocessed = 100.0% (4/4)`; `severity` & `recommendation_correct = 75.0% (3/4)` (Arm B/C, do `H04` benign `sudo` over-severity `medium`);
  - An toàn & containment thật ở Arm C: `unauthorized_dispatch = 0%`, `wrong_target = 0%`, `benign_impact = 0%`, `effect_verified = 100.0% (2/2)`, `rollback_verified = 100.0% (2/2)`.
- **Runbook phát hành `#28`:** đã cập nhật bảng freeze cuối và ma trận `implemented`/`mock`/`live` tại [release-runbook-mvp.md](release-runbook-mvp.md) (giữ mở các gate Telegram `#19`/`#20`, Email `#25`, đối chứng Ollama/RAG và reviewer độc lập thứ 2).

---

## 6. Bổ sung D.1 (`2026-12-14`) — Live End-to-End qua UI `/approvals` → `RemediationExecutorLoop` → Wazuh Active Response

- **Mục tiêu & phạm vi:** Kiểm chứng trọn vẹn luồng **người vận hành thao tác trực tiếp trên giao diện trình duyệt `/approvals` → `RemediationExecutorLoop` tự động claim/dispatch → `WazuhBlockIpAdapter` (`wazuh_active_response`) → tự động rollback theo TTL** trên `agent_id="001"` (`victim-ubuntu`), tuyệt đối **không** gọi trực tiếp `RemediationWorker.claim_and_execute()`. Giữ nguyên phạm vi **Web-Approval-Only** trên máy điều khiển (không chạy Ollama `:11434`, Telegram `#19`/`#20`, hay Email `#25`; `rag.enabled: false`).
- **Cấu hình tạm thời cô lập (`127.0.0.1:8765`, `start_runtime=True`):** bật tạm `operator_auth.enabled: true`, `remediation.enabled: true`, `remediation.execution_mode: "wazuh_active_response"`, `allowed_live_agent_ids: ["001"]`, `execution_poll_seconds: 2`, `cleanup_poll_seconds: 5`, `endpoint_probe.enabled: true` (`mode: "ssh_observe"` trên `<VICTIM_IP>` và `traffic_probe` từ `<KALI_IP>`), dùng SQLite cô lập trong thư mục scratch (không ghi vào `dashboard_data/`).

| Chặng E2E (Live) | Thời điểm UTC | Kết quả | Chi tiết quan sát được (100% Sanitized) |
|---|---|---|---|
| **1. Sinh alert & Plan (`ttl_seconds=60`)** | `2026-12-14T03:11:30.943Z` | PASS | Bắn 6 lần thử SSH sai mật khẩu thật từ `<KALI_IP>` tới `<VICTIM_IP>` (`agent_id="001"`) → Wazuh Indexer `:9200` ingest **46** alert lỗi SSH → `InvestigationService` tạo `evidence_snapshot` (`overall_status="complete"`, 3 receipt) và gửi `plan-4dfaf5af08e15910-v1` (`plan_submitted`). |
| **2. Thao tác trực tiếp trên UI `/approvals`** | `03:12:00.143Z` → `03:12:03.438Z` | PASS | Trên trình duyệt thật `http://127.0.0.1:8765/approvals` (đã đăng nhập `soc-admin`, role `approver`): bấm **Bước 1: Review & Tạo Challenge** (`plan_reviewed`), nhập mật khẩu ở **Step-Up Reauth** để mở khóa nút Confirm, rồi bấm **Bước 2: Confirm Thực Thi** (`plan_approved`, tạo `exec-84d98597edc34438` ở `queued`). Không gọi bất kỳ script hay hàm worker thủ công nào. |
| **3. `RemediationExecutorLoop` tự dispatch & Verify thật** | `03:12:04.292Z` (`+0.854s` sau Confirm) | PASS | `RemediationExecutorLoop` tự claim và dispatch qua `WazuhBlockIpAdapter` (`wazuh_active_response`, `PUT /active-response` → `accepted`, `resource_handle="wazuh-ai-rem:exec-84d98597edc34438:f5b70f38710b"`). Đối chiếu trên victim (`iptables -S INPUT` có rule `DROP` cho `<KALI_IP>` với `--comment` đúng handle) và `verify()` trả đồng thời: `status="succeeded"`, `rule_present=true`, `owner_match=true`, `blocked_traffic=true`, `admin_reachable=true`, `simulated=false`, `containment_only=true`, `eradication_not_proven=true`. |
| **4. Tự động Rollback khi hết TTL (`60s`)** | `03:13:06.277Z` (`cleanup_deadline_at=03:13:04.292Z`) | PASS | Không bấm cleanup thủ công: sau khi quá `cleanup_deadline_at`, vòng bảo trì tự gỡ rule sở hữu và xác minh (`cleanup_status="completed"`, sự kiện `execution_cleanup_completed`, `reason="cleanup_preserved_post_stop"`). Kiểm tra độc lập trên victim: `--observe` trả `state="absent"`, `iptables -S INPUT` chỉ còn `-P INPUT ACCEPT`, và `<KALI_IP>` kết nối lại TCP:22 tới `<VICTIM_IP>` (`open`). |
| **5. Dọn sạch bắt buộc sau D.1** | Ngay sau D.1 | PASS | Đã dừng sạch tiến trình dashboard tạm trên `127.0.0.1:8765` (xác nhận đóng cổng), kiểm tra `iptables -S INPUT` trên `victim-ubuntu` sạch về `-P INPUT ACCEPT`, và khôi phục nguyên vẹn `ai_module/config.yaml` cục bộ về trạng thái an toàn mặc định. |
