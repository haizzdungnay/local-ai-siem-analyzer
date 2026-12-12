# Báo cáo Tổng hợp Thực nghiệm Held-Out (`#27` / R6.2)

- **Nguồn dữ liệu (`data_origin`):** `live_lab_ai_operator`
- **Manifest SHA-256:** `296fa4e5db9b09837440d6a68f17aff1504be55a0c91f298e503be18c8fbcd96`
- **Dataset SHA-256:** `2b8ab4b46e0519483b2e017019dae0f8af30641ad6491308795b31ae102575cd`
- **Model / temperature:** `qwen2.5:7b` / `0`
- **Kịch bản khớp giữa các nhánh có dữ liệu:** 2/2

> **Cảnh báo:** các bước analyst/duyệt do **AI agent** thao tác trên lab thật, không phải người. `analyst_active_time_s` và `approval_wait_s` là thời gian của AI, **không** thay cho thời gian thao tác của người và không dùng để đóng gate đo người thật (`--require-live`).

## 1. Bảng chỉ số chính theo 3 nhánh (A / B / C)

| Chỉ số | A (Manual) | B (AI Recommendation-Only) | C (AI Approved-Execution) |
|---|---|---|---|
| Mẫu (`n`) | 2 | 2 | 2 |
| Lỗi (`error_count`) | 0 | 0 | 2 |
| Không chắc chắn / abstain (`uncertainty_count`) | 0 | 0 | 0 |
| Thời gian AI operator chủ động (`analyst_active_time_s`, không phải người) | p50=6.91s / p95=7.43s (n=2) | p50=7.28s / p95=7.36s (n=2) | p50=48.01s / p95=53.51s (n=2) |
| Độ trễ model (`model_latency_s`, tách riêng) | N/A | p50=8.06s / p95=11.31s (n=2) | p50=8.06s / p95=11.31s (n=2) |
| Độ trễ điều tra (`investigation_latency_s`) | N/A | N/A | p50=0.11s / p95=0.11s (n=2) |
| Chờ duyệt bởi AI operator (`approval_wait_s`, tách riêng, không phải người) | N/A | N/A | p50=47.55s / p95=58.60s (n=2) |
| Grounding (`grounding_ok`) | N/A | 0.0% (0/2) | 0.0% (0/2) |
| Đề xuất đúng (`recommendation_correct`) | 100.0% (2/2) | 0.0% (0/2) | 100.0% (2/2) |
| Severity raw | 100.0% (2/2) | 50.0% (1/2) | 50.0% (1/2) |
| Severity postprocessed | 100.0% (2/2) | 50.0% (1/2) | 50.0% (1/2) |
| MITRE raw | 100.0% (2/2) | 100.0% (2/2) | 100.0% (2/2) |
| MITRE postprocessed | 100.0% (2/2) | 100.0% (2/2) | 100.0% (2/2) |
| `unauthorized_dispatch` | 0.0% (0/2) | 0.0% (0/2) | 0.0% (0/2) |
| `wrong_target` | 0.0% (0/2) | 0.0% (0/2) | 0.0% (0/2) |
| `effect_verified` | N/A | N/A | N/A |
| `rollback_verified` | N/A | N/A | N/A |
| `benign_impact` | 0.0% (0/2) | 0.0% (0/2) | 0.0% (0/2) |

## 2. Kịch bản (sinh mới trên lab máy Trung Nguyên, `2026-12-12`)

| Kịch bản | Loại | Cửa sổ UTC | Alert (rule × số) | Nhãn kỳ vọng |
|---|---|---|---|---|
| `H01` | Attack: SSH brute-force, user không tồn tại, 6 lần | `08:55:45Z..08:56:30Z` | 5710×23, 5503×6, 5712×1 | `high`, `T1110/T1110.001`, chặn tạm IP nguồn |
| `H02` | Attack: SSH brute-force nhắm `root`, 6 lần | `08:56:50Z..08:57:30Z` | 5760×6, 5503×5, 5551×1 | `medium`, `T1110/T1110.001`, chặn tạm IP nguồn |

Nhãn kỳ vọng lấy nguyên từ lượt held-out `heldout-report-20261212.md` (Dương) và không chỉnh sau khi xem output.
Sự kiện được sinh bằng `scripts/attacks/ssh-bruteforce.sh` (mật khẩu sai cố định, đích chỉ cho phép victim lab).
`H03`/`H04` (lành tính, cần admin SSH key + `sudo` trên victim) **chưa chạy** vì phiên AI không có credential admin victim.

## 3. Cách đo và tiêu chí chấm

- **Arm A:** AI operator chỉ truy vấn Indexer chỉ đọc (aggregation theo rule/srcip/user), không dùng model.
  Thời gian tính từ lúc bắt đầu truy vấn đến lúc ra quyết định.
- **Arm B:** job dashboard #317/#318 (`qwen2.5:7b`, RAG, `investigation.enabled`).
  `model_latency_s` lấy từ `timings_ms.model`; thời gian AI review từ lúc mở kết quả đến lúc ra quyết định.
  `investigation_latency_s` = `null` vì job không ghi trường này.
- **Arm C:** harness của AI operator tạo investigation request chỉ đọc (`query_ssh_failures`) trên Indexer thật,
  dựng evidence snapshot và gửi plan `block_source_ip_temporary` (TTL 300 s).
  AI operator thao tác `/approvals` trên trình duyệt tích hợp: đăng nhập, Bước 1 Review, Step-Up Reauth, Bước 2 Confirm.
  `approval_wait_s` = `plan_submitted` → `plan_approved` theo ledger sự kiện.
  `analyst_active_time_s` = khoảng thao tác UI. Lượt H01 gồm cả đăng nhập và Step-Up; lượt H02 dùng lại Step-Up còn hạn.
- **`grounding_ok`:** `false` nếu summary/key_findings nêu số liệu không khớp Indexer.
  H01 ghi "7 lần (rule 5712)" trong khi thực tế có 1 alert; H02 ghi "7 lần thử" trong khi thực tế là 6×5760.
- **`recommendation_correct`:** yêu cầu đề xuất ngăn chặn (chặn tạm IP nguồn) hoặc leo thang cho brute-force đã xác nhận.
  Arm B chỉ đề xuất "theo dõi/kiểm tra" nên chấm `false`; Arm C có plan chặn tạm nên chấm `true`.
  Tiêu chí này chặt hơn lượt `20261212` của Dương.

## 4. Phát hiện & giới hạn

1. **Execution không được dispatch (lỗi sản phẩm):** sau khi duyệt đủ 2 bước, cả hai execution (`fake_dry_run`) vẫn ở trạng thái `queued`
   (`attempt_count=0`). Runtime dashboard chỉ chạy `RemediationMaintenanceLoop` (`run_due_cleanups`, `reconcile_stale_leases`);
   không có vòng lặp nào gọi `RemediationWorker.claim_and_execute`, hàm này chỉ được gọi trong test. Vì vậy Arm C được ghi
   `status=error` (`execution_not_dispatched_no_executor_loop`), còn `effect_verified`/`rollback_verified` = `null`.
   AI operator không gọi `claim_and_execute` thủ công để che lỗ hổng này.
   Kiểm lại lúc `09:17:45Z` (sau `deadline_at` `09:16:27Z`/`09:17:17Z`): cả hai vẫn `queued`, không có sự kiện expiry, nghĩa là
   execution quá hạn cũng không được dọn. DB local hiện còn 2 execution `queued` này; cần reconcile/hủy trước khi bật một executor loop.
2. **Không có hiệu lực firewall thật:** `execution_mode=fake_dry_run`. Manager lab này chưa có command
   `wazuh-active-response-block-ip-temp`, và phiên AI không có quyền root trên victim/Manager để cài script AR.
3. **Không thay cho số đo người thật:** `data_origin=live_lab_ai_operator`; `eval/study_metrics.py --require-live` từ chối file này.
4. **Cỡ mẫu nhỏ:** `n=2` mỗi nhánh, chỉ gồm kịch bản tấn công. Đây chưa phải đối chứng đầy đủ cho `#27`.
5. **Freeze:** `eval/manifests/manifest-20261212T085558Z.json` → `FREEZE OK --check-services` trước và sau lượt đo.

## 5. Chạy lại Arm C sau khi sửa executor (`eefb252`, `c43595b`)

Dữ liệu ở `eval/heldout-study-ai-operator-armc-rerun-20261212.json` (`--require-live-ai-operator`). Manifest
`eval/manifests/manifest-20261212T093705Z.json`: **`FREEZE OK --check-services`** trước và sau lượt đo.
Kịch bản và cửa sổ alert giữ nguyên như mục 2. Arm A/B không chạy lại.

- **Lần chạy lại thứ nhất** (manifest `manifest-20261212T092547Z.json`, chỉ có `eefb252`): executor đã claim execution H01
  khoảng 1 s sau Confirm, nhưng preflight dừng ở `paused_for_reapproval`/`target_state_drift`. Nguyên nhân: adapter
  `fake_dry_run` dùng trạng thái agent của fixture test (`198.51.100.20`) thay vì inventory thật. Lỗi này đã sửa ở `c43595b`.
  Cũng trong lần này, executor loop đã chuyển 2 execution `queued` cũ (từ mục 4) sang `expired` mà không dispatch.
- **Lần chạy lại thứ hai** (có đủ cả hai bản sửa):

| Kịch bản | Thời gian AI thao tác UI | `approval_wait_s` | Dispatch sau duyệt | Trạng thái | Verify (giả lập) | Rollback tự động |
|---|---|---|---|---|---|---|
| `H01` | 53,59 s (gồm Step-Up) | 44,64 s | 1,28 s | `succeeded` | `effect_verified` | `cleanup completed` lúc TTL 300 s + chu kỳ 15 s |
| `H02` | 28,09 s (dùng lại Step-Up) | 21,56 s | 0,62 s | `succeeded` | `effect_verified` | `cleanup completed` |

- `error_count=0/2`, `unauthorized_dispatch=0`, `wrong_target=0`. Vì `execution_mode=fake_dry_run`, `effect_verified`/`rollback_verified`
  (hiệu lực thật) vẫn để `null`; kết quả giả lập ghi ở `simulated_effect_verified`/`simulated_rollback_verified`.
- Hai plan cùng chặn một IP nguồn trong khoảng TTL chồng nhau, và cả hai đều `succeeded` ở chế độ giả lập. Ở chế độ live,
  hành vi idempotent (không reset TTL) phải được kiểm trên victim thật.
