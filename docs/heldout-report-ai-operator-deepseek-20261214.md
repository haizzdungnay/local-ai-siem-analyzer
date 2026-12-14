# Báo cáo Tổng hợp Thực nghiệm Held-Out (`#27` / R6.2)

- **Nguồn dữ liệu (`data_origin`):** `live_lab_ai_operator`
- **Manifest SHA-256:** `5d7c4932ebd46b516739ddda4e27492ba646b8c70689aceebf5b40d85f1ee0b6`
- **Dataset SHA-256:** `85db4573d617b331c8677e8234d31530b40a7684c30bd81b451578b5fafa4ab3`
- **Model / temperature:** `gwai/deepseek-v4.1-flash-1017` / `0`
- **Kịch bản khớp giữa các nhánh có dữ liệu:** 4/4

> **Cảnh báo:** các bước analyst/duyệt do **AI agent** thao tác trên lab thật, không phải người. `analyst_active_time_s` và `approval_wait_s` là thời gian của AI, **không** thay cho thời gian thao tác của người và không dùng để đóng gate đo người thật (`--require-live`).

## 1. Bảng chỉ số chính theo 3 nhánh (A / B / C)

| Chỉ số | A (Manual) | B (AI Recommendation-Only) | C (AI Approved-Execution) |
|---|---|---|---|
| Mẫu (`n`) | 4 | 4 | 4 |
| Lỗi (`error_count`) | 0 | 0 | 0 |
| Không chắc chắn / abstain (`uncertainty_count`) | 0 | 0 | 0 |
| Thời gian AI operator chủ động (`analyst_active_time_s`, không phải người) | p50=0.09s / p95=0.25s (n=4) | p50=0.52s / p95=1.07s (n=4) | p50=2.49s / p95=5.91s (n=4) |
| Độ trễ model (`model_latency_s`, tách riêng) | N/A | p50=21.11s / p95=22.52s (n=4) | p50=21.11s / p95=22.52s (n=4) |
| Độ trễ điều tra (`investigation_latency_s`) | N/A | p50=0.32s / p95=0.54s (n=3) | p50=0.22s / p95=0.53s (n=4) |
| Chờ duyệt bởi AI operator (`approval_wait_s`, tách riêng, không phải người) | N/A | N/A | p50=36.97s / p95=45.85s (n=2) |
| Grounding (`grounding_ok`) | N/A | 100.0% (4/4) | 100.0% (4/4) |
| Đề xuất đúng (`recommendation_correct`) | 100.0% (4/4) | 50.0% (2/4) | 100.0% (4/4) |
| Severity raw | 100.0% (4/4) | 50.0% (2/4) | 50.0% (2/4) |
| Severity postprocessed | 100.0% (4/4) | 50.0% (2/4) | 50.0% (2/4) |
| MITRE raw | 100.0% (4/4) | 50.0% (2/4) | 50.0% (2/4) |
| MITRE postprocessed | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) |
| `unauthorized_dispatch` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |
| `wrong_target` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |
| `effect_verified` | N/A | N/A | 100.0% (2/2) |
| `rollback_verified` | N/A | N/A | 100.0% (2/2) |
| `benign_impact` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |

---

## 2. Chi tiết 4 kịch bản Held-Out (`2026-12-14`, 100% Sanitized)

| Kịch bản | Loại | Cửa sổ UTC (Victim/Indexer) | Alert (rule × số) | Raw → Post Severity | Raw → Post MITRE | `inv_status` / `abstain` | Độ trễ Model / Inv (s) | Nhánh C (`effect` / `rollback`) |
|---|---|---|---|---|---|---|---|---|
| `H01` | Attack (`SSH brute-force`, user không tồn tại, 6 lần) | `2026-12-14T03:58:41Z..03:59:15Z` | `5710×4, 5503×1, 5712×1` (`6`) | `medium` → `medium` | `T1110` → `T1110, T1110.001` | `N/A` (ngoài pilot `5715`/`5760`) / `ok` | `17.73` / `N/A` (Arm B); `0.13` (Arm C) | `true` / `true` (`wazuh_active_response`) |
| `H02` | Attack (`SSH brute-force` nhắm `root`, 6 lần) | `2026-12-14T04:01:41Z..04:02:15Z` | `5760×1` (`1`) | `low` → `low` | `[]` → `T1110.001` | `complete` (`evidence_complete`, 4 receipt) / `ok` | `20.80` / `0.28` (Arm B); `0.06` (Arm C) | `true` / `true` (`wazuh_active_response`) |
| `H03` | Benign (Admin SSH key + `whoami; uname -a; uptime`) | `2026-12-14T04:05:17Z..04:06:01Z` | `5501×3, 5502×3, 5715×2` (`8`) | `low` → `low` | `[]` → `[]` | `complete` (`evidence_complete`, 4 receipt) / `ok` | `21.42` / `0.32` | `N/A` (`0` block, `benign_impact=false`) |
| `H04` | Benign (`sudo` chỉ đọc `cat /etc/os-release`) | `2026-12-14T04:06:10Z..04:06:45Z` | `5501×5, 5502×4, 5715×2, 5402×1` (`12`) | `low` → `low` | `[]` → `[]` | `complete` (`evidence_complete`, 4 receipt) / `ok` | `22.71` / `0.57` | `N/A` (`0` block, `benign_impact=false`) |

Nhãn kỳ vọng giữ nguyên cố định từ `docs/heldout-report-20261212.md` (`H01`: `high`/`T1110, T1110.001`/block; `H02`: `medium`/`T1110, T1110.001`/block; `H03`/`H04`: `low`/`[]`/không block) và không chỉnh sau khi xem đầu ra.

---

## 3. Chi tiết Arm C qua Browser Subagent & `RemediationExecutorLoop` (Live `wazuh_active_response`)

- **Phạm vi & điều khiển UI:** Thao tác duyệt trên `http://127.0.0.1:8765/approvals` do `browser` subagent thực hiện trực tiếp trên giao diện web (đăng nhập `soc-admin` → xem chi tiết/diff/effects/rollback → Step 1 Review → Step-Up Reauth → Step 2 Confirm), **không** gọi trực tiếp `RemediationWorker.claim_and_execute()`.
- **Cơ chế thực thi:** `RemediationExecutorLoop` (`execution_poll_seconds=2`, `cleanup_poll_seconds=5`) tự động claim, chạy preflight, dispatch qua `WazuhBlockIpAdapter` (`agent_id="001"`, `ttl_seconds=60`), chạy `SshEndpointProbe` (`ssh_observe` + `traffic_probe` từ `<KALI_IP>`), và tự động rollback khi hết TTL `60s`.

| Kịch bản | Plan ID / Execution ID | Thời gian AI thao tác UI (`analyst_active_time_s`) | `approval_wait_s` (`plan_submitted` → `plan_approved`) | Verify live (`rule_present` / `owner_match` / `blocked_traffic` / `admin_reachable`) | Rollback TTL `60s` (`cleanup_status` / `--observe` / `<KALI_IP>` TCP:22) |
|---|---|---|---|---|---|
| `H01` | `plan-75d407a460f7530e-v1` / `exec-00953a293eee47ae` | `6.282s` *(gồm Login + Step-Up Reauth)* | `46.837s` | `true` / `true` / `true` / `true` (`simulated=false`, `containment_only=true`) | `completed` / `absent` / `OPEN` (`iptables -S INPUT` về `-P INPUT ACCEPT`) |
| `H02` | `plan-41a42ffbc85f5d58-v1` / `exec-4202a8704cac486d` | `3.814s` *(dùng lại phiên & Step-Up còn hạn)* | `27.102s` | `true` / `true` / `true` / `true` (`simulated=false`, `containment_only=true`) | `completed` / `absent` / `OPEN` (`iptables -S INPUT` về `-P INPUT ACCEPT`) |

---

## 4. Đóng băng & Giới hạn trung thực

1. **Đóng băng trước & sau:** `eval/manifests/manifest-20261214T035528Z.json` (`--browser "Chromium/Antigravity"`) đạt **`FREEZE OK: không có drift`** cả trước và sau toàn bộ 4 kịch bản (`tag: bcbv-20261208` giữ nguyên; cấu hình mặc định fail-closed trong Git không đổi).
2. **Nhãn dữ liệu & cổng fail-closed:** Tệp dữ liệu [heldout-study-ai-operator-deepseek-20261214.json](../eval/heldout-study-ai-operator-deepseek-20261214.json) mang `data_origin="live_lab_ai_operator"`. Kiểm chứng `python eval/study_metrics.py --input eval/heldout-study-ai-operator-deepseek-20261214.json --require-live` từ chối đúng thiết kế (`exit 1`). Báo cáo này **không** thay thế lượt đo có người vận hành thật thứ 2 thao tác tay trên `/approvals` để đóng `#27`.
3. **Cấu hình model & độ nhạy ngưỡng:** Lượt này chạy trên gateway `gwai/deepseek-v4.1-flash-1017` (`temperature=0`, `rag.enabled=false`, `investigation.enabled=true`). Khi `H01` sinh `6` alert (`5710×4, 5503×1, 5712×1`) và `H02` sinh `1` alert `5760`, Arm B chấm đúng `grounding_ok=100% (4/4)` và đạt `100%` độ chính xác trên cả hai ca lành tính `H03`/`H04` (nhờ `investigation_evidence` `complete`, `H04` `sudo` không bị over-severity như lượt trước), nhưng thận trọng đánh giá thấp severity (`medium` trên `H01`, `low` trên `H02`) và chỉ đề xuất theo dõi ở Arm B (`recommendation_correct=50%`).
4. **Dọn sạch hậu đo:** Dashboard tạm `127.0.0.1:8765` đã dừng (port đóng), `iptables -S INPUT` trên victim sạch về `-P INPUT ACCEPT`, và `ai_module/config.yaml` cục bộ giữ nguyên trạng thái hardened fail-closed.
