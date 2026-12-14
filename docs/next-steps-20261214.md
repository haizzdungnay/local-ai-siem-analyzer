# Việc cần làm tiếp sau replay Runbook `#28` & held-out Ollama (`2026-12-14`)

Mốc: `main` @ `91baacf` (CI 4/4 PASS). Phạm vi phát hành đã chốt **Web-Approval-Only**. Tài liệu nguồn:
- `docs/live-acceptance-20261214.md` Mục 4: replay Mục 5 live, tất cả PASS.
- `docs/heldout-report-ai-operator-ollama-20261214.md`: held-out AI operator trên `qwen2.5:7b` + RAG.
- `docs/release-runbook-mvp.md`: biên bản replay và phạm vi phát hành.

Nguyên tắc chung:
- Không sửa `playbooks.yaml`, prompt, ngưỡng hay bộ chấm cho tới khi **khóa `#27`**.
- Không chạm `tag: bcbv-20261208`.
- Mọi kết quả phải ghi `CHANGELOG.md` rồi `HANDOFF.md`, chỉ dùng placeholder hoặc IP RFC 5737 trong file được track.

---

## Giai đoạn 1 — Quyết định & đóng gate (không cần sửa code)

| # | Việc | Người | Máy | Tiêu chí xong |
|---|---|---|---|---|
| 1.1 | Quyết định đóng `#28` (replay Mục 5 live đã PASS, người thao tác là AI agent) | Dương + Nguyên | — | **Đã chốt `2026-12-14` (Nguyên):** đóng dựa trên replay AI, không bấm lại bằng người; giới hạn ghi tại `docs/bcbv-fact-sheet.md` Mục 4 |
| 1.2 | Chốt hướng cho `#27` | Dương + Nguyên | — | **Đã chốt `2026-12-14` (Nguyên): hướng B** — ghi nhận giới hạn "chỉ có số liệu AI operator" (`docs/bcbv-fact-sheet.md` Mục 3–4) rồi đóng; `#27` coi như **đã khóa**, mở Giai đoạn 2 |
| 1.3 | ~~*(Nếu chọn A)*~~ *Không chạy (chọn B)* — Held-out người thật `H01`–`H04` × A/B/C | **Nguyên** thao tác tay | **Máy Nguyên**: lab đã cài AR, timer cleanup, khóa `ssh_observe` | Freeze manifest mới trên cây sạch → đo với `data_origin="live_lab_human"` → `study_metrics.py --require-live` PASS → `freeze_manifest.py --verify … --check-services` = `FREEZE OK` |
| 1.4 | Đóng `#23` | Dương + Nguyên | — | Sau 1.1 và 1.2; các chỗ chồng lấn playbook chuyển sang `#51`. **Đã chốt `2026-12-14` (Nguyên)** đóng cùng `#28` |
| 1.5 | Đánh dấu `#19`, `#20`, `#25` ngoài phạm vi MVP (hậu đồ án) | Dương | — | Comment lý do lên từng issue (đã ghi trong runbook), rồi đóng hoặc gắn nhãn tùy nhóm |
| 1.6 | Đóng `#46`, rồi epic `#10` | Dương | — | Khi các issue con ở trên đã đóng |

**Lưu ý khi chạy 1.3 (rút từ lượt AI operator; giữ lại cho lần đo sau nếu cần):**
- Đăng nhập và Step-Up **trước** khi plan được tạo. Worker chỉ chấp nhận evidence ≤ `remediation.max_evidence_age_seconds` (mặc định `60s`) tính từ lúc tạo plan, quá hạn thì execution vào `evidence_stale`; xem dòng "Độ tươi evidence" trên `/approvals` (`#47`, đã sửa).
- Giữ khoảng **≥ 40s yên lặng** trước mỗi kịch bản, và không SSH vào victim trong cửa sổ đo: phiên SSH kiểm tra sinh `5715/5501/5502` giống hệt kịch bản benign.
- Đồng bộ giờ máy điều khiển trước (`#53`: lệch −22s là do máy điều khiển Windows chạy nhanh, không phải victim); nếu chưa đồng bộ thì phải quy đổi cửa sổ theo độ lệch đo được.
- Nếu job phân tích kẹt `pending`, kiểm `GET /api/runtime/health` (`#49`, đã sửa: loop tự retry); chỉ khởi động lại dashboard khi `status="dead"`; không đổi code/config giữa vòng đo.

---

## Giai đoạn 2 — Sửa lỗi phát hiện (chỉ sau khi khóa `#27`)

Tất cả gán cho **Nguyên**. Có thể làm trên máy bất kỳ (code + test). Kiểm chứng live lại trên lab Nguyên nếu cần.

| Issue | Mức ưu tiên | Tóm tắt | Kiểm chứng |
|---|---|---|---|
| [`#49`](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/49) | **Cao** | Thread `dashboard-worker`/`delivery` chết vĩnh viễn khi SQLite `database is locked` → job kẹt `pending` không báo lỗi | Test giả lập `OperationalError` một lần, loop vẫn chạy; tìm transaction giữ khóa > 5s. **Đã sửa `2026-12-14`:** retry/backoff 3 loop, `GET /api/runtime/health`, cảnh báo transaction giữ khóa ≥ `2s` |
| [`#47`](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/47) | **Cao** | `max_evidence_age_seconds=60` cố định → `evidence_stale` khi duyệt chậm | Cấu hình được + đếm ngược trên `/approvals` + test biên. **Đã sửa `2026-12-14`:** `remediation.max_evidence_age_seconds` (`30..600`, mặc định `60`), dòng "Độ tươi evidence" đếm ngược, thông báo khi execution dừng vì evidence cũ; replay live 2 ca PASS (`docs/live-acceptance-20261214.md` Mục 5) |
| [`#48`](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/48) | Trung bình | Plan trùng `(request_id, plan_version)` trả `500` thay vì `409` | Test hồi quy trả `409 plan_version_conflict`. **Đã sửa `2026-12-14`:** kiểm tra trùng trong transaction trước bước supersede → `409 plan_version_conflict` (gợi ý `plan_version` kế tiếp), không đổi plan cũ; kiểm chứng trên runtime thật (`docs/live-acceptance-20261214.md` Mục 6) |
| [`#50`](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/50) | Trung bình | `citation_check`/`overclaim_check` dương tính giả (dấu câu cuối token, từ tiếng Việt, dấu chấm trong IP) | Test với chính câu output H02/H03/H04; ghi changelog vì đổi cách chấm `grounding_ok`. **Đã sửa `2026-12-14`:** bỏ dấu câu cuối token user/IP, token không phải ASCII không coi là user, tách câu không cắt trong IPv4/số thập phân. Chấm lại trên output đã lưu: `H03` đạt grounding (B `0/4` → `1/4`); `H04` vẫn bị `overclaim_check` gắn cờ câu "đăng nhập SSH thành công cho user root" |
| [`#51`](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/51) | Trung bình | Sudo lành tính bị floor `medium` do `B2_sensitive_account` (`5715` root); gộp regex `5402`/`5403` và `num_ctx` `#40` | Chạy lại eval/regression, không làm hụt ca attack. **Đã sửa `2026-12-14`:** `playbooks.trusted_admin_sources` (mặc định rỗng) miễn `B2_sensitive_account` cho root đăng nhập bằng khóa từ nguồn quản trị đã khai báo; regex `S_root_shell` nhận wrapper `env`; `5403` dùng playbook `5402`; `num_ctx` tối đa `32768` khi GPU ≥ 14 GB; `overclaim_check` bỏ qua câu đăng nhập SSH root khi có `5715` root. Regression tất định `403` ca eval không đổi; live: `H04` `medium` → `low`, `H01`–`H03` giữ nguyên; cửa sổ noise 01/12 phủ `95/95` nhóm nhưng model nâng `high` (`docs/live-acceptance-20261214.md` Mục 7) |
| [`#52`](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/52) | Thấp | Window investigation không ghi `timings_ms.investigation` | Provenance có khóa timing + test. **Đã sửa `2026-12-14`:** `timings_ms.investigation` (ms, `null` khi không chạy) + `duration_ms` từng target trong provenance/báo cáo; `prompt` không còn cộng lẫn thời gian điều tra; live `H02`–`H04` `206–251 ms` (`docs/live-acceptance-20261214.md` Mục 8) |
| [`#53`](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/53) | Thấp (lab) | Lệch đồng hồ −22s. **Đo lại `2026-12-14`:** victim đã chạy NTP (`systemd-timesyncd`) và đúng giờ; máy điều khiển Windows mới chạy nhanh `22,53s` (Windows Time chưa đồng bộ), Kali bị VMware Tools kéo theo giờ host | **Đã xử lý `2026-12-14`:** tắt VMware timesync trên Kali; chỉnh đồng hồ máy điều khiển theo NTP → lệch tối đa ~`19ms` giữa victim / Manager / Kali / máy điều khiển. Windows Time chưa tự đồng bộ được (dịch vụ không nhận phản hồi NTP) → đo lại trước mỗi vòng đo live |

Thứ tự gợi ý: `#53` (làm ngay) → khóa `#27` → `#49` → `#47` → `#48` → `#50` → `#51` → `#52`.

Mỗi PR sửa lỗi cần:
- full `pytest` PASS, `check_tracked_secrets.py` PASS, `git diff --check` sạch;
- cập nhật `CHANGELOG.md` + `HANDOFF.md`;
- nếu đổi hành vi remediation: replay lại ca liên quan trong Mục 5 `docs/release-runbook-mvp.md`.

---

## Giai đoạn 3 — Hậu đồ án (ngoài phạm vi MVP)

- Telegram pairing/poller và nút duyệt (`#19`, `#20`); Email + đồng bộ quyết định đa kênh (`#25`).
- TLS reverse proxy có xác thực riêng cho `/approvals` ngoài loopback.
- Cải thiện chất lượng model nhánh B: đếm đúng số lần thử, đề xuất chặn IP khi brute-force rõ ràng (đo lại sau `#50`/`#51`).

---

## Trạng thái lab máy Nguyên (để tái sử dụng)

- Victim `agent_id="001"`: đã cài script AR (sha256 `9efe0c8c…`), `protected_ips.conf`, `wazuh-ai-rem-cleanup.timer` (30s), khóa `ssh_observe` cho `root` chỉ dùng từ máy quản trị. Firewall ở `-P INPUT ACCEPT`.
- `ai_module/config.yaml` cục bộ vẫn fail-closed (không bật `remediation`/`operator_auth`). Config và DB live tạm nằm ngoài repo; khi chạy lại, tạo config scratch theo Mục 2–3 runbook.
- Manifest held-out gần nhất: `eval/manifests/manifest-20261214T062806Z.json`.
