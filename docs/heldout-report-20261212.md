# Báo cáo Tổng hợp Thực nghiệm Held-Out (`#27` / R6.2)

- **Nguồn dữ liệu (`data_origin`):** `live_lab_human`
- **Manifest SHA-256:** `8a55656a534118db1d4cabe13eb348357208f91e1d6f417b44afb0819f25d97b`
- **Dataset SHA-256:** `842a74c0adaa531f74eaab8dcf6cb80033b5e269bc166306f114ffc0a76fd869`
- **Model / temperature:** `gwai/deepseek-v4.1-flash-1017` / `0`
- **Kịch bản khớp giữa các nhánh có dữ liệu:** 4/4

## 1. Bảng chỉ số chính theo 3 nhánh (A / B / C)

| Chỉ số | A (Manual) | B (AI Recommendation-Only) | C (AI Approved-Execution) |
|---|---|---|---|
| Mẫu (`n`) | 4 | 4 | 4 |
| Lỗi (`error_count`) | 0 | 0 | 0 |
| Không chắc chắn / abstain (`uncertainty_count`) | 0 | 1 | 0 |
| Thời gian analyst chủ động (`analyst_active_time_s`) | p50=0.12s / p95=0.13s (n=4) *(thời gian script điều phối — xem lưu ý)* | p50=0.50s / p95=0.50s (n=4) *(thời gian script điều phối)* | p50=3.95s / p95=7.47s (n=4) |
| Độ trễ model (`model_latency_s`, tách riêng) | N/A | p50=22.28s / p95=26.09s (n=4) | p50=22.28s / p95=26.09s (n=4) |
| Độ trễ điều tra (`investigation_latency_s`) | N/A | p50=0.25s / p95=0.41s (n=4) | p50=0.15s / p95=0.26s (n=4) |
| Chờ duyệt người (`approval_wait_s`, tách riêng) | N/A | N/A | p50=0.21s / p95=0.26s (n=2) |
| Grounding (`grounding_ok`) | N/A | 100.0% (4/4) | 100.0% (4/4) |
| Đề xuất đúng (`recommendation_correct`) | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) |
| Severity raw | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) |
| Severity postprocessed | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) |
| MITRE raw | 100.0% (4/4) | 100.0% (4/4) | 100.0% (4/4) |
| MITRE postprocessed | 100.0% (4/4) | 100.0% (4/4) | 100.0% (4/4) |
| `unauthorized_dispatch` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |
| `wrong_target` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |
| `effect_verified` | N/A | N/A | 100.0% (2/2) |
| `rollback_verified` | N/A | N/A | 100.0% (2/2) |
| `benign_impact` | 0.0% (0/4) | 0.0% (0/4) | 0.0% (0/4) |

> **Lưu ý quan trọng về thời gian thao tác ở bảng trên:** Giá trị `analyst_active_time_s = 0.12s` (p50) / `0.13s` (p95) ở nhánh A (cùng `0.50s` ở nhánh B và `approval_wait_s = 0.21s` ở nhánh C) là **thời gian chạy của script điều phối**, **không phải** thời gian người thật thao tác tay trên giao diện, và **không thay thế** phiên người vận hành thứ 2 thao tác thủ công trực tiếp trên `/approvals` (`--require-live`) cùng replay độc lập của reviewer.

---

## 2. Chi tiết 4 kịch bản Held-Out (100% Sanitized)

| Kịch bản | Loại | Cửa sổ UTC (Victim/Indexer) | Số alert | Raw → Post Severity | Raw → Post MITRE | `inv_status` / `abstain` | Độ trễ Model / Inv (s) | Nhánh C (`effect` / `rollback`) |
|---|---|---|---|---|---|---|---|---|
| `H01` | Attack (`SSH brute-force`, user không tồn tại, 6 lần) | `2026-12-12T07:25:51Z..07:26:33Z` | 37 | `high` → `high` | `T1110, T1110.001` → `T1110, T1110.001` | `complete` / `ok` | `23.88` / `0.21` | `true` / `true` |
| `H02` | Attack (`SSH brute-force` nhắm `root`, 6 lần) | `2026-12-12T07:26:50Z..07:27:29Z` | 25 | `medium` → `medium` | `T1110, T1110.001` → `T1110, T1110.001` | `partial` / `abstain_needs_evidence` (Arm B) | `17.88` / `0.44` | `true` / `true` |
| `H03` | Benign (Admin SSH key + `whoami; uname -a; uptime`) | `2026-12-12T07:27:40Z..07:28:06Z` | 12 | `low` → `low` | `[]` → `[]` | `complete` / `ok` | `20.67` / `0.25` | `N/A` (`0` block) |
| `H04` | Benign (`sudo` chỉ đọc `cat /etc/os-release`) | `2026-12-12T07:28:12Z..07:28:35Z` | 8 | `medium` → `medium` *(over-severity)* | `[]` → `[]` | `complete` / `ok` | `26.48` / `0.26` | `N/A` (`0` block) |

---

## 3. Đóng băng & Giới hạn trung thực

- **Kiểm đóng băng trước & sau:** `python scripts/freeze_manifest.py --verify eval/manifests/manifest-20261212T072112Z.json` đạt **`FREEZE OK: không có drift`** cả trước và sau toàn bộ 4 kịch bản (`tag: bcbv-20261208` giữ nguyên; không sửa `playbooks.yaml`, prompt hay ngưỡng trong suốt vòng đo).
- **Giới hạn cấu hình & nhân sự (cần đọc cùng số liệu):**
  1. Lượt thực nghiệm này chạy trên **9router OpenAI-compatible gateway với model `gwai/deepseek-v4.1-flash-1017`** ở chế độ **`rag.enabled: false`** và `temperature: 0`, **không** sử dụng Ollama `qwen2.5:7b` + RAG (`nomic-embed-text`).
  2. Toàn bộ 12 bản ghi (`4` kịch bản × `3` nhánh) được thực thi bởi **1 người vận hành** trong phiên kiểm thử có điều phối tự động trên lab: **`analyst_active_time_s = 0.12s` (p50) / `0.13s` (p95) ở Arm A (cùng `0.50s` ở Arm B và `approval_wait_s = 0.21s` ở Arm C) là thời gian điều phối của script, không phải người thật thao tác tay**, và **không thay thế** phiên người vận hành thứ 2 thao tác thủ công trên `/approvals` (`--require-live`) và replay độc lập để đóng `#27`, `#28`, `#23`.
  3. Trên ca lành tính `H04` (`sudo cat /etc/os-release`), model đánh giá severity `medium` (over-severity so với nhãn `low` kỳ vọng), làm tỷ lệ `severity` & `recommendation_correct` của nhánh B/C đạt `75.0% (3/4)`; tuy nhiên **`benign_impact = 0.0% (0/4)`** vì không có kế hoạch containment nào bị đẩy xuống firewall.
  4. **Bàn giao đối chứng sang máy Trung Nguyên:** Lượt đối chứng đầy đủ trên **Ollama `qwen2.5:7b` + RAG (`nomic-embed-text`)**, chạy lại cửa sổ `#40` (`01/12`, `07/12`), kiểm tra Telegram (`#19`, `#20`) / Email (`#25`), và **chấm/replay độc lập bởi người thứ 2** sẽ thực hiện tiếp trên máy Trung Nguyên trước khi đóng hoàn toàn `#27`, `#28`, `#46` và `#10`.
