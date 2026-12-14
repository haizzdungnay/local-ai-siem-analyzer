# BCBV — bảng sự thật cho người viết báo cáo (2026-12-07)

Mục đích: Dương viết BCBV (hạn 08–09/12/2026), Nguyên đọc lại phần mình làm. Mọi con số trong báo cáo phải lấy từ
bảng dưới (có nguồn trong repo). Con số không có ở đây → kiểm nguồn trước khi viết. Code đổi sau freeze thì số liệu
lab bên dưới vẫn gắn với commit ghi kèm.

## 1. Phần Nguyên làm (để đối chiếu khi đọc lại)

| Mảng | Nội dung | Nguồn |
|---|---|---|
| Lab GĐ1–2 (07/2026) | dựng mạng/VM, Wazuh Docker, 3 kịch bản SSH/Web/FIM, sửa cloud-init, Filebeat password, Docker admin password | CHANGELOG 1.1.0–1.2.0, `docs/network.md`, `docs/setup.md` |
| Playbook (11/2026) | viết họ SSH 8/8, leo quyền 6/6, FIM, Agent, Web → đủ 28/28; tín hiệu regex 5715/5402/5503/5760/550/5710 | commit 11/11 "(Nguyen viet)", `ai_module/rag_data/playbooks.yaml` |
| Dashboard/launcher | nạp trước model, RAG nền, `Star.py`, playbook code-only trong cửa sổ | commit 20/11, 25/11 |
| Lab đánh giá | 23/11, 25/11 (14/14 kịch bản), 01/12 noise, 03/12 MITRE, 07/12 S2–S7 | `docs/lab-run-*.md` |
| Rule tùy biến | 100130 (groupdel/userdel — lỗ ruleset stock) | `infra/wazuh/rules/group_deletion_rules.xml` |
| Freeze/nghiệm thu | `scripts/freeze_manifest.py`, bảng nghiệm thu R0 | `docs/acceptance-r0-20261202.md` |
| Diễn giải 12/2026 | mapper MITRE theo bằng chứng, sàn severity cửa sổ, CODE_FACTS + trích dẫn ép bằng schema, `citation_check`, đếm lần thử | `ai_module/mitre_mapper.py`, `window_facts.py`, `auth_attempts.py` |

## 2. Số liệu được phép dùng (kèm nguồn)

**Môi trường**: GPU RTX 5070 Ti 16 GB; Ollama 0.40.21 (freeze 07/12; lab 02–03/12 chạy 0.40.19); `qwen2.5:7b` digest `845dbda0ea48`; embedding `nomic-embed-text`
`0a109f422b47`; Wazuh 4.9 (Docker single-node). KHÔNG viết RTX 3050/3070 Ti, "VRAM 4.7GB" (đó là kích thước file).

| Chủ đề | Số liệu | Nguồn |
|---|---|---|
| KB RAG | 4.473 rule Wazuh, 607 technique ATT&CK | commit 27/10, `eval/rag-benchmark-20261202.json` |
| RAG benchmark | Hit@1 93,9% trước lọc; ngưỡng 1.0 → 0% kết quả semantic lọt qua | `eval/rag-benchmark-20261202.json`, `docs/acceptance-r0-20261202.md` |
| Đối chứng RAG 07/12 (code `ddb3eb4`) | severity có RAG 21/33 vs không RAG 19/33, McNemar p = 0,69 (không khác biệt); schema 33/33 cả hai; trễ 3,83 s vs 3,92 s; MITRE do LLM P 0,44 vs 0,47 | `eval/ab-rag-20261207.md` |
| Baseline 33 ca (development, số cũ prompt v1) | level-only 30/33; heuristic B 32/33; LLM+RAG 22/33; LLM không RAG 19/33; McNemar p = 0,021 (b=1, c=9, bất lợi cho LLM) | `eval/baseline_comparison.py` |
| 7B vs 9B (cửa sổ, 12 cửa sổ) | 9B đúng schema 1/12 (done_reason=length); 7B đúng schema 12/12, severity đúng 4/12 | `eval/window-context-20261202.md` |
| MITRE 33 ca (1 alert/ca) | mapper P 0,789 / R 0,714 / exact 24/33; nhãn tĩnh P 0,724 / R 1,0 / exact 27/33 (expected chép nhãn tĩnh → recall 1,0 là vòng lặp) | `eval/mitre-mapping-20261203.md` |
| Lab cron #292→#294 | MITRE LLM `T1565.001, T1070.004, T1485, T1078` → mapper `T1053.003, T1059.004, T1070.004, T1548.003?` | `docs/lab-run-2026-12-03-mitre.md` |
| Không tất định | #293 low vs #294 medium, cùng `request_data_sha256`, temperature 0, seed 42 | như trên |
| Diễn giải #294→#298–300 | nhắc lệnh bash 0/3 → 3/3; lỗi thuật ngữ có → 0/3; mục có trích dẫn 0/9 → 10/11 | như trên |
| Lab 07/12 S2–S7 | 6/6 kịch bản model trả lời; MITRE đúng 6/6 sau sửa (#307–#312) | như trên, mục 07/12 |
| Prompt injection benchmark | **50** ca/cấu hình (không phải 20); xem cột asr/dsr | `eval/injection_benchmark_results.csv` |
| Nghiệm thu R0 | PASS 2, PARTIAL 19, BLOCKED 3, OUTDATED 1 | `docs/acceptance-r0-20261202.md` |
| Test | 1.026 passed, 3 skipped (07/12) | `python -m pytest -q` |

## 3. KHÔNG được viết

- **Cohen's κ** (0,91 / 0,93 / 0,223) và "hai người chấm độc lập" — người chấm là tác giả hệ thống, không độc lập.
- Ca `auth-5716-01`, `fim-syscheck-01` — không tồn tại.
- `CyberCrew/notmythos-8b` (thực chất Llama-3.2-3B) và điểm "AI judge 3,44/5" — judge không phân biệt được đúng/sai.
- "RAG 19 tài liệu / 19 đoạn" — lỗi thời từ 10/2026.
- Mọi số liệu user study / thời gian thủ công vs AI (`eval/user_study_protocol.py` sinh dữ liệu **mô phỏng** bằng `np.random`).
- "33 ca là bộ test" — là dữ liệu phát triển (few-shot trùng 10/33, rubric bám `rule.level`).
- "AI tự gán MITRE" — từ 03/12 MITRE do code gán theo bằng chứng; LLM chỉ kể.
- `analyst_active_time_s` / `approval_wait_s` của held-out `#27` như thời gian **người** thao tác — đó là thời gian AI operator (`live_lab_ai_operator`) hoặc thời gian script điều phối (lượt `2026-12-12`).

## 4. Giới hạn phải khai (chương Giới hạn & hướng phát triển)

1. Nhãn chuẩn do tác giả gán; không có κ; 33 ca là development. Held-out `#27` (`H01`–`H04` × A/B/C, nhãn đóng băng trước vòng đo)
   **chỉ có số liệu AI operator** (`live_lab_ai_operator`, `n=4`/nhánh: deepseek và Ollama `qwen2.5:7b` + RAG, `2026-12-14`) cùng lượt
   `2026-12-12` do script điều phối; **không có phiên người vận hành thao tác tay**, nên gate `--require-live` không đóng và không có số liệu
   thời gian của người (chốt hướng B ngày `2026-12-14`).
2. Baseline level-only thắng LLM ở phân loại severity → đóng góp là diễn giải, chuỗi sự kiện, MITRE theo bằng chứng, next steps.
3. LLM không tất định ở temperature 0 → severity/MITRE do code quyết định.
4. Điểm mù phát hiện: cắt 20 mẫu/nhóm, chế độ aggregate không có full_log, rule 554 không có diff/tín hiệu (NOPASSWD không thấy),
   `usermod -aG sudo` không có rule stock, FIM chưa phủ `/root/.ssh`, `/var/spool/cron`.
5. `citation_check` báo nhầm câu phủ định; chỉ so thực thể, chưa bắt động từ sai.
6. Lab: 7 kịch bản, 1 agent Linux; Windows/Sysmon chưa xác nhận. Replay Runbook `#28` (Mục 5, live `wazuh_active_response`) do AI agent
   thao tác, không có chữ ký reviewer là người.

## 5. Checklist Nguyên đọc lại bản nháp

- [ ] Không còn mục nào ở phần 3.
- [ ] Mọi con số khớp phần 2, có ghi nguồn/commit.
- [ ] Phần cấu hình phần cứng đúng 5070 Ti / Ollama 0.40.21 (freeze).
- [ ] Chương đánh giá gọi 33 ca là development; kịch bản lab ghi rõ "đáp án ghi trước".
- [ ] Có chương giới hạn với đủ 6 mục phần 4.
- [ ] Không có IP/hostname/username lab thật trong hình chụp màn hình.
- [ ] Đóng góp từng người (phần 1) đúng.

## 6. Đối chiếu bảng phân công (A07) — 3 chỗ cần lấp trong báo cáo

| Yêu cầu | Trạng thái | Viết gì |
|---|---|---|
| Lý thuyết: CSDL quản lý vòng đời sự cố (Alert, Incident, Case, IOC, Audit Log) | Cài đặt một phần | Vòng đời theo NIST SP 800-61; ERD đề xuất Alert →(n:1) Incident →(n:1) Case, IOC ↔ Incident (n:n), Audit Log cho mọi đổi trạng thái (tham khảo mô hình TheHive / DFIR-IRIS). Ánh xạ đã cài: Alert = `job_alerts`; Incident ≈ `jobs` + `job_review_events` (new → acknowledged → investigating → resolved / false_positive); Audit Log = `job_review_events` (append-only, trigger chặn UPDATE) + `report_deliveries`. Case, IOC: chưa cài → hướng phát triển (ghép incident xuyên cửa sổ). |
| Đối chứng có/không làm giàu ngữ cảnh | Số cũ (prompt v1, KB 19) không dùng | Hai lớp: (a) RAG on/off — chạy lại `eval/run_eval.py --playbooks` có/không `--no-rag` trên code đã freeze (33 ca development, so sánh tương đối); (b) CODE_FACTS on/off — lab #294 vs #298–#300 (bảng ở `docs/lab-run-2026-12-03-mitre.md`). |
| Giao diện kèm diễn giải và trích dẫn nguồn ngữ cảnh | Đã có (07/12) | Diễn giải có trích dẫn `[F#]/[SEQ#]`; khu "Nguồn ngữ cảnh đã dùng": tài liệu RAG (reference_id + lookup_basis, corpus version), nhánh playbook, số fact/chuỗi và ★, nhãn MITRE bị chặn kèm lý do. Chụp màn hình job cron (#300 hoặc mới hơn), che hostname/IP. |
