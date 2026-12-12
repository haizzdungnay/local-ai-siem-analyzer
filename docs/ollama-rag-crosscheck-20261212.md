# Đối chứng Ollama `qwen2.5:7b` + RAG trên lab máy Trung Nguyên (`#40`, `#14`/`#15`, `#27`) — 2026-12-12

> Phạm vi: chỉ phần **máy** (model/RAG/investigation). Đây **không phải** lượt held-out đầy đủ của `#27`:
> chưa có thời gian thao tác tay của người vận hành thứ 2 (`analyst_active_time_s`, `approval_wait_s`)
> và chưa chạy Arm A/C. Mọi IP, hostname, tên user và tên máy đã được lược bỏ.

## 1. Cấu hình và đóng băng

- Code `1a655f0` (cây sạch khi đo), Ollama `qwen2.5:7b` (`temperature=0`, `num_ctx=16384`, `max_tokens=4096`),
  RAG `nomic-embed-text` (`rule-mitre-sections-v3`, 6.251 doc), `investigation.enabled=true`
  (`pilot_rules: 5715, 5760`, `retention_days: null`), `remediation`/`operator_auth` không bật.
- Manifest `eval/manifests/manifest-20261212T082630Z.json`
  (`manifest_sha256=515975df9a061d288d6d3cbcc8e77b51849bbf6f4509af5a40c2a7d0b0d0d080`):
  `python scripts/freeze_manifest.py --verify … --check-services` cho **`FREEZE OK`** trước và sau lượt đo.
  Lượt đo nhánh `retention_days: 1` là biến thể cấu hình tạm có chủ ý; config được khôi phục trước lần verify sau.
- Preflight: Indexer `:9200` và Manager `:55000` đều PASS. Ollama báo WARN chỉ vì thiếu `qwen2.5:3b`
  (model demo); `qwen2.5:7b` và `nomic-embed-text` đều có mặt.
- Sửa config cục bộ (không track): `ai_module/config.yaml` có hai khóa `dashboard:`. Khóa sau đè mất
  `max_groups_in_prompt: 100` / `max_window_prompt_chars: 64000`, nên runtime rơi về mặc định code 20 / 24000.
  Đã gộp thành một khóa trước khi freeze.

## 2. `#40` — cửa sổ noise 01/12 (12:47–13:52 giờ victim)

| Job | Model / nhánh | Trạng thái | Nhóm đưa vào / tổng | `dropped_groups_for_budget` | `represented_alerts` | Severity / conf |
|---|---|---|---|---|---|---|
| #289 (01/12, nhánh `e96bad4`) | `qwen2.5:7b` | partial | 19 / 95 | 76 | 33 / 174 | medium / 75 |
| #291 (01/12, `main`) | `qwen2.5:7b` | partial | — | — | — | medium / 75 |
| **#313** (12/12, `1a655f0`) | `qwen2.5:7b` + RAG | partial | 15 / 95 | **80** | **29 / 174** | medium / 75 |

- `#313` bỏ nhóm vì lý do `reserve_output_tokens`: phải chừa 2.048 token output tối thiểu trong `num_ctx=16384`.
  Đã có `prompt_eval_count=11.887` và không cần `context_length_retry`. Trần nhóm cấu hình không phải là
  yếu tố giới hạn.
- RAG `partial` (`query_budget_reached`, 8 truy vấn, 11 chunk), cùng cảnh báo `rag_latency_budget_exceeded`.
  Truy vấn đầu tốn ~5,2 s embedding do khởi động lạnh. Severity floor `medium` do 550 `B2_unverified_config_modification`.
- Nhận định: với `num_ctx=16384`, việc cải thiện của `#40` không làm tăng độ phủ của cửa sổ 174 alert
  (80 so với 76 nhóm bị bỏ). Muốn phủ hết thì cần `num_ctx` lớn hơn hoặc giảm `max_tokens`.
  Thay đổi cấu hình này phải làm sau khi freeze, không làm giữa vòng held-out.

## 3. `#14` / `#15` — cửa sổ SSH thật trên Indexer (investigation + RAG)

Sự kiện được sinh bằng `scripts/attacks/ssh-bruteforce.sh` từ máy attacker lab: mỗi kịch bản 6 lần thử, dùng mật khẩu sai cố định,
và script chỉ cho phép đích là victim lab.

| Job | Kịch bản | Alert (rule × số) | Retention | Trạng thái job | Investigation | MITRE | Severity / conf | Model (s) | Job (s) |
|---|---|---|---|---|---|---|---|---|---|
| #314 | user không tồn tại | 5710×23, 5503×6, 5712×1 | đủ (`null`) | succeeded | không có target (5710 ngoài pilot) | T1110, T1110.001 | medium / 85 | 5,54 | 6,76 |
| #315 | nhắm `root` | 5760×6, 5503×5, 5551×1 | đủ (`null`) | succeeded | `complete` / `evidence_complete` (4/4 truy vấn) | T1110, T1110.001 | medium / 85 | 4,69 | 6,12 |
| #316 | nhắm `root` (cùng cửa sổ) | như trên | **thiếu** (`retention_days: 1`) | **partial** | `partial` / `abstain_needs_evidence`: `Q_historical_pair_30d=retention_insufficient` | T1110, T1110.001 | medium / 85 | 3,96 | 5,59 |

- Cả ba job đều phủ đủ nhóm (`dropped_groups_for_budget=0`), RAG `used`.
- Khi thiếu retention, hệ thống hạ trạng thái job xuống `partial` và gắn `investigation_evidence_incomplete`,
  không khẳng định "không có lịch sử". Hành vi này đúng thiết kế fail-closed.
- Sai lệch grounding: summary của #315/#316 ghi "8 lần thử thất bại". Indexer thực tế có 6 alert 5760 và 5 alert 5503.
  Cần chấm lại tiêu chí `grounding_ok` khi đưa vào held-out.

## 4. Việc còn mở (không đóng bằng số liệu máy)

- `#27`: chưa có người vận hành thứ 2 thao tác tay, nên `analyst_active_time_s` và `approval_wait_s` chưa có.
  H03/H04 (admin SSH bằng key, `sudo` chỉ đọc) chưa sinh được vì phiên này không có credential admin victim.
  Indexer của lab này không chứa các cửa sổ H01–H04 của lượt deepseek, nên không so sánh cặp được trên cùng alert.
- `#23` / `#28`: cần reviewer độc lập replay `docs/release-runbook-mvp.md`.
- `#19`, `#20`, `#25`: chưa bắt đầu.
