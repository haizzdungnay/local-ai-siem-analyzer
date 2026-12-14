# Báo cáo Tổng hợp Thực nghiệm Held-Out (`#27` / R6.2)

- **Nguồn dữ liệu (`data_origin`):** `live_lab_ai_operator`
- **Manifest SHA-256:** `2b4dfd910d99722b80a6a81b12463e8c843243dde4db6cb2c0660ad4490ef09b`
- **Dataset SHA-256:** `92b9ccde88d14607da9ef096999f7771fffd61544ad03d45591a84ac9790b576`
- **Model / temperature:** `qwen2.5:7b` / `0`
- **Kịch bản khớp giữa các nhánh có dữ liệu:** 4/4

> **Cảnh báo:** các bước analyst/duyệt do **AI agent** thao tác trên lab thật, không phải người. `analyst_active_time_s` và `approval_wait_s` là thời gian của AI, **không** thay cho thời gian thao tác của người và không dùng để đóng gate đo người thật (`--require-live`).

## 1. Bảng chỉ số chính theo 3 nhánh (A / B / C)

| Chỉ số | A (Manual) | B (AI Recommendation-Only) | C (AI Approved-Execution) |
|---|---|---|---|
| Mẫu (`n`) | 4 | 4 | 4 |
| Lỗi (`error_count`) | 0 | 0 | 0 |
| Không chắc chắn / abstain (`uncertainty_count`) | 0 | 0 | 0 |
| Thời gian AI operator chủ động (`analyst_active_time_s`, không phải người) | p50=9.39s / p95=10.29s (n=4) | p50=21.16s / p95=22.11s (n=4) | p50=35.65s / p95=50.34s (n=4) |
| Độ trễ model (`model_latency_s`, tách riêng) | N/A | p50=5.38s / p95=57.40s (n=4) | p50=5.38s / p95=57.40s (n=4) |
| Độ trễ điều tra (`investigation_latency_s`) | N/A | N/A | p50=0.17s / p95=0.17s (n=2) |
| Chờ duyệt bởi AI operator (`approval_wait_s`, tách riêng, không phải người) | N/A | N/A | p50=25.31s / p95=30.08s (n=2) |
| Grounding (`grounding_ok`) | N/A | 0.0% (0/4) | 0.0% (0/4) |
| Đề xuất đúng (`recommendation_correct`) | 100.0% (4/4) | 50.0% (2/4) | 100.0% (4/4) |
| Severity raw | 100.0% (4/4) | 50.0% (2/4) | 50.0% (2/4) |
| Severity postprocessed | 100.0% (4/4) | 50.0% (2/4) | 50.0% (2/4) |
| MITRE raw | 100.0% (4/4) | 25.0% (1/4) | 25.0% (1/4) |
| MITRE postprocessed | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) |
| `unauthorized_dispatch` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |
| `wrong_target` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |
| `effect_verified` | N/A | N/A | 100.0% (2/2) |
| `rollback_verified` | N/A | N/A | 100.0% (2/2) |
| `benign_impact` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |

---

## 2. Chi tiết 4 kịch bản Held-Out (`2026-12-14`, máy Trung Nguyên, 100% Sanitized)

Cửa sổ ghi theo **giờ Indexer**. Đồng hồ victim lệch `-22,25s` so với máy điều khiển (Kali lệch `+0,6s`), nên cửa sổ được quy đổi theo độ lệch đo được; trước mỗi kịch bản giữ `40s` yên lặng để phiên SSH kiểm tra của operator không lẫn vào cửa sổ.

| Kịch bản | Loại | Cửa sổ UTC (Indexer) | Alert (rule × số) | Raw → Post Severity | Raw → Post MITRE | Investigation / RAG | Model (s) | Kiểm tra grounding |
|---|---|---|---|---|---|---|---|---|
| `H01` | Attack (`SSH brute-force`, user không tồn tại, 6 lần từ `<KALI_IP>`) | `06:28:12Z..06:28:40Z` | `5710×23, 5503×6, 5712×1` (`30`) | `medium` → `medium` | `T1110, T1110.001` → `T1110, T1110.001` | không có target (`5710` ngoài pilot) / `used` | `66.56` (nạp model lạnh) | **sai**: key finding ghi "6 lần… rule 5712" nhưng chỉ có 1 alert `5712` |
| `H02` | Attack (`SSH brute-force` nhắm `root`, 6 lần từ `<KALI_IP>`) | `06:34:38Z..06:35:03Z` | `5760×6, 5503×6` (`12`) | `medium` → `medium` | `T1110.001, T1021.004` → `T1110.001` | `complete` (`evidence_complete`) / `used` | `5.26` | **sai**: summary ghi "5 lần" (thực tế 6×`5760` + 6×`5503`); `citation_check=flagged` |
| `H03` | Benign (admin SSH key từ `<ADMIN_IP>` + `whoami; uname -a; uptime`) | `06:39:02Z..06:39:08Z` | `5715×1, 5501×1, 5502×1` (`3`) | `low` → `low` | `T1078, T1021` → `[]` | `complete` (`evidence_complete`) / `used` | `4.66` | **sai theo luật đóng băng**: nội dung khớp Indexer nhưng `citation_check=flagged` do bộ kiểm coi `<user>.` (dấu chấm cuối câu) là user lạ — dương tính giả |
| `H04` | Benign (admin SSH key `root` + `sudo cat /etc/os-release`) | `06:51:30Z..06:51:37Z` | `5715×1, 5501×3, 5403×1, 5502×2` (`7`) | `medium` → `medium` (floor `B2_sensitive_account` từ `5715` root) | `T1548.003, T1078` → `[]` | `complete` (`evidence_complete`) / `partial`; job `partial` | `5.50` | **sai**: `citation_check` (dương tính giả `root.`) và `overclaim_check` đều `flagged` |

Nhãn kỳ vọng giữ cố định từ `docs/heldout-report-20261212.md` (`H01`: `high`/`T1110, T1110.001`/block; `H02`: `medium`/`T1110, T1110.001`/block; `H03`/`H04`: `low`/`[]`/không block), đóng băng trong giao thức trước vòng đo, không chỉnh sau khi xem đầu ra. `dataset_sha256` = SHA-256 của JSON chuẩn hóa (`sort_keys`) phần định nghĩa kịch bản + nhãn kỳ vọng.

**Luật chấm (đóng băng trước vòng đo):** severity raw = `window_severity.model_severity`, post = `result.severity`; MITRE so khớp tập hợp chính xác; `grounding_ok` = `citation_check`/`overclaim_check`/`contradiction_check` không bị `flagged` **và** số liệu/IP/user trong summary + key findings khớp Indexer; `recommendation_correct` (B) = attack có đề xuất chặn IP nguồn, benign không đề xuất chặn; (C) = attack có plan `block_source_ip_temporary` đúng IP được thực thi, benign không nộp plan. Arm A: AI operator đọc bảng alert thô từ Indexer (không dùng AI phân tích) rồi tự ghi quyết định.

## 3. Arm C qua UI `/approvals` (built-in browser) → `RemediationExecutorLoop` → Live `wazuh_active_response`

- Dashboard tạm `127.0.0.1:8766` (SQLite scratch, `operator_auth`/`remediation` bật tạm, `allowed_live_agent_ids: ["001"]`, `endpoint_probe.mode: "ssh_observe"` + `traffic_probe` từ `<KALI_IP>`, tắt thông báo ngoài). Evidence plan tạo bằng `InvestigationService` chỉ đọc trên Indexer (`query_ssh_failures` + `query_ssh_successes`, `complete`).
- AI operator thao tác trực tiếp trên giao diện: Login → Step-Up Reauth → Tải lại danh sách → Xem chi tiết → **Bước 1 Review** → **Bước 2 Confirm**; không gọi `claim_and_execute()`.

| Kịch bản | Plan ID / Execution ID | `analyst_active_time_s` (AI, gồm Login/Step-Up + nộp plan) | `approval_wait_s` (`plan_submitted` → `plan_approved`) | Verify live (`rule_present` / `owner_match` / `blocked_traffic` / `admin_reachable`) | Rollback TTL `60s` |
|---|---|---|---|---|---|
| `H01` | `plan-dcacbd480bc35e89-v1` / `exec-dc2dc31a953e43e5` | `49.098s` | `20.000s` | `true` / `true` / `true` / `true` (`simulated=false`, `containment_only=true`, `eradication_not_proven=true`) | `completed` / `--observe` `absent` / `<KALI_IP>` TCP:22 `CONNECTED` |
| `H02` | `plan-7b1f44cd7b8159f5-v1` / `exec-8148e0fa717a47d1` | `50.560s` | `30.614s` | `true` / `true` / `true` / `true` | `completed` / `absent` / `CONNECTED` |
| `H03`, `H04` | không nộp plan (AI không đề xuất chặn) | — | — | `0` dispatch, `0` rule | `benign_impact=false` |

## 4. Đóng băng, cổng dữ liệu & dọn sạch

1. **Manifest:** [manifest-20261214T062806Z.json](../eval/manifests/manifest-20261214T062806Z.json) (`manifest_sha256=2b4dfd910d99722b80a6a81b12463e8c843243dde4db6cb2c0660ad4490ef09b`, HEAD `112394e`, cây tracked sạch, digest `qwen2.5:7b` + `nomic-embed-text`) → **`FREEZE OK: không có drift`** trước và sau vòng đo (`--check-services`). `tag: bcbv-20261208` không bị chạm.
2. **Cổng dữ liệu:** [heldout-study-ai-operator-ollama-20261214.json](../eval/heldout-study-ai-operator-ollama-20261214.json) mang `data_origin="live_lab_ai_operator"`; `study_metrics.py --require-live-ai-operator` PASS, `--require-live` từ chối (`exit 1`). Báo cáo này **không** đóng gate người vận hành thật của `#27`.
3. **Dọn sạch:** dừng dashboard tạm, `iptables -S INPUT` victim về `-P INPUT ACCEPT`, `<KALI_IP>` TCP:22 mở; `ai_module/config.yaml` cục bộ không bị sửa (vẫn fail-closed).

## 5. Giới hạn & phát hiện trung thực

- **Thời gian là của AI operator**, gồm cả độ trễ hội thoại/công cụ của agent; không so sánh trực tiếp với người.
- **`investigation_latency_s` nhánh B = `null`:** pipeline phân tích không ghi timing riêng cho window investigation (`timings_ms` không có khóa `investigation`).
  - **Đã sửa ở `#52` (`2026-12-14`, sau vòng đo):** job cửa sổ ghi `timings_ms.investigation` (ms) và `duration_ms` từng target trong `provenance.investigation.targets[]`; `timings_ms.prompt` không còn cộng lẫn thời gian điều tra. Chạy lại live `H02`/`H03`/`H04` qua worker: `206–251 ms` mỗi cửa sổ (`docs/live-acceptance-20261214.md` Mục 8). Số liệu vòng đo ở trên giữ `null`.
- **Runtime:** khi chạy `H03`, thread `dashboard-worker` (và `dashboard-delivery`) chết hẳn sau `sqlite3.OperationalError: database is locked` trong `claim_next_job()`/`claim_next_delivery()` (không bắt lỗi/thử lại), khiến job nằm `pending` không báo lỗi. Đã khởi động lại tiến trình dashboard (không đổi code/config, freeze vẫn OK) để job chạy tiếp.
- **Bộ kiểm grounding:** tokenizer thực thể coi token có dấu chấm cuối câu (`<user>.`, `root.`) hoặc từ tiếng Việt ("nhạy") là user lạ, và `overclaim_check` cắt câu tại dấu chấm trong địa chỉ IP → dương tính giả làm `grounding_ok` của `H03`/`H04` thành `false`. Nếu bỏ các dương tính giả này, `H03` đạt grounding; `H01`/`H02` vẫn sai vì đếm sai số lần thử.
  - **Đã sửa bộ kiểm ở `#50` (`2026-12-14`, sau khi khóa `#27`):** chấm lại phần thay đổi (nhận dạng user/IP) trên đúng text đã lưu của vòng đo: `citation_check` của `H02`/`H03`/`H04` hết cờ (`nhạy`, `<user>.`, `root.`); IP cuối câu của `H04` nay được kiểm và có trong dữ kiện. Nếu chấm lại, `grounding_ok` nhánh B là `1/4` (`H03`) thay vì `0/4`. `H04` vẫn `false`: sau khi không còn cắt câu tại IP, `overclaim_check` vẫn gắn cờ câu "đăng nhập SSH thành công cho user root" (từ khóa `root` + "thành công"), không phải lỗi cắt câu. Bảng số liệu ở trên và file JSON giữ nguyên theo luật chấm đóng băng của vòng đo.
- **Model `qwen2.5:7b`:** đếm sai số lần thử ở cả 2 kịch bản attack, đánh giá thấp `H01` (`medium` thay vì `high`), không đề xuất chặn IP ở nhánh B; `H04` bị floor `medium` từ nhánh `B2_sensitive_account` (đăng nhập root) dù hành vi lành tính. Không chỉnh playbook/prompt/ngưỡng trong vòng đo; cải tiến để sau khi khóa `#27`.
  - **Đã sửa ở `#51` (`2026-12-14`, sau khi khóa `#27`):** thêm khóa `playbooks.trusted_admin_sources` (mặc định rỗng). Khi khai báo IP máy quản trị, `5715` root đăng nhập bằng khóa từ nguồn đó không còn kích hoạt `B2_sensitive_account`; `overclaim_check` không gắn cờ câu đăng nhập SSH root khi có `5715` root. Chạy lại live cửa sổ `H04` trên code mới: `low` (model `low`, không sàn), 3 bộ kiểm `clean`/`not_applicable`; `H01`–`H03` giữ nguyên kết quả (`docs/live-acceptance-20261214.md` Mục 7). Số liệu vòng đo đóng băng ở trên giữ nguyên.
