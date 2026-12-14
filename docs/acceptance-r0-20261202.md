# Nghiệm thu R0 (#32): bảng bằng chứng, 2026-12-02

Phạm vi: gom bằng chứng hiện có cho issue #32 "[Nghiệm thu R0] Kiểm chứng thực tế Indexer, model và UI/report sau #11/#12" và đánh dấu việc còn phải chạy live. Tài liệu này **chưa phải kết quả nghiệm thu**: chưa có reviewer SOC ký, chưa có mục nào đạt PASS.

- Baseline tài liệu: `origin/main` `fcd79d7` (#37), worktree `claude/acceptance-r0-20261202`. Code R0: #11 `680502b` (PR #30), #12 `147095c`/merge `910dbc8` (PR #31), policy `playbook-evidence-v2` (`ai_module/playbooks.py:20`).
- Chạy lại test trên worktree này (Linux, offline): `python -B -m pytest tests -q -p no:cacheprovider -rs` → **815 passed, 3 skipped** (chromadb chưa cài; Ollama không chạy ở cổng mặc định; benchmark live chưa opt-in). Đây là TEST, không phải bằng chứng Indexer/model/browser.
- Nhãn dữ liệu: toàn bộ lab 23–25/11 và 01/12 là **development** (kịch bản và regex do cùng người soạn). Không có kết quả held-out nào tồn tại; #27/#40 chưa chạy. Không dùng tài liệu này để nêu accuracy.
- Không ghi IP/hostname/credential/fingerprint. Placeholder: `<SIEM>`, `<VICTIM_IP>`, `<KALI_IP>`, `<DESKTOP_IP>`.

## Quy ước

| Trạng thái | Nghĩa |
|---|---|
| PASS | Có bằng chứng live khớp đầy đủ item (chưa có mục nào) |
| PARTIAL | Có một phần live hoặc chỉ test/mock; còn thiếu phần ghi ở cột cuối |
| FAIL | Đã chạy live và sai kỳ vọng (chưa có mục nào được ghi FAIL cho item bắt buộc; lỗi #286/#287 ghi ở mục "Phát hiện") |
| BLOCKED | Phụ thuộc người/quyết định chưa có |
| TODO-LIVE | Chưa có bằng chứng nào; chạy được khi lab bật |
| OUTDATED | Mô tả trong #32 không còn đúng với code/bằng chứng hiện tại |

Loại bằng chứng theo #32: `LIVE`, `LIVE_SOURCE+FAULT_PROXY`, `MOCK`, `BROWSER`. Thêm `TEST` = pytest tự động (là MOCK theo định nghĩa #32) và `NONE`. Ghép bằng dấu `+` khi item có cả hai.

Nguồn viết tắt: `L23` = `docs/lab-run-2026-11-23.md`; `L25` = `docs/lab-run-2026-11-25.md`; `W34` = `eval/window-context-20261130.md` và `.json`; `N01` = `docs/lab-run-2026-12-01-noise.md` **chỉ có trên nhánh PR #39** `origin/claude/ollama-context-estimate-20261201` (chưa ở main); `H39` = `HANDOFF.md` cùng nhánh đó. Test dẫn bằng `file:dòng` trên worktree này.

## Tóm tắt

25 item: **PASS 2 · PARTIAL 19 · FAIL 0 · BLOCKED 3 · TODO-LIVE 0 · OUTDATED 1.** (cập nhật 10:58: C1 PASS phần UI sau V4; B7 PASS live; B1 TODO-LIVE → PARTIAL sau V3, thiếu provenance trong export)

- BLOCKED: B8, B9, Z2 (cần reviewer SOC có tên).
- TODO-LIVE: B1 (analyze_alert + playbook với Ollama thật trên SHA R0), B7 (hai test skip chưa chạy với Ollama thật).
- OUTDATED: C4 (playbook đã nối vào window/aggregate từ 2026-11-28).

## Bảng bằng chứng

### Điều kiện bắt đầu

| Id | Item (rút gọn) | Trạng thái | Loại | Bằng chứng | Còn thiếu |
|---|---|---|---|---|---|
| Đ1 | Manifest: SHA, OS/Python/browser, Indexer version, mapping/timezone, Ollama + digest, hash config/prompt/KB/playbook/policy | PARTIAL | LIVE | W34 `.json`: Ollama 0.35.1, Windows, Python 3.13.2, Indexer 7.10.2, digest `qwen2.5:7b` `845dbda0ea48…` (`lab[].model_digest`), base `f09dc23`. N01 §3: Ollama 0.40.19, job #286–#288 trên `fcd79d7`, #289 trên `e96bad4` (PR #39). N01 §0 P2: victim Asia/Ho_Chi_Minh, SIEM Etc/UTC. Wazuh Manager 4.9 (N01 §2). Policy `playbook-evidence-v2` | Một manifest duy nhất cho SHA sẽ nghiệm thu (sau merge #41/#39/#38/#42); phiên bản browser; hash `playbooks.yaml`, prompt, KB, config đã giảm dữ liệu; mapping `timestamp`/timezone Indexer; xác nhận Ollama 0.40.19 trùng máy chạy job |
| Đ2 | Nguồn alert là Indexer :9200, account chỉ đọc; không dùng :55000 | PARTIAL | LIVE | Job #281–#289 đọc `wazuh-alerts-*` qua :9200 (L25 §5, N01 §3); `ai_module/config.example.yaml:1-3` ghi :55000 không dùng lấy alert; W34 dòng đầu: "Indexer thật ở chế độ chỉ đọc"; phiên 01/12: :9200 trả 401 khi không auth | Bằng chứng quyền chỉ đọc của account dashboard: `GET /_plugins/_security/authinfo` + role được gán (chỉ `read`/`search`, không `write`/`delete`); ghi tên role, không ghi mật khẩu |
| Đ3 | Chốt agent/time range, retention thực, số alert đối chiếu, bộ ca development; baseline 7B, 3B chỉ demo | PARTIAL | LIVE | Agent 001, cửa sổ 25/11 16:47–19:48 (L25 §5), 01/12 12:47–13:52 (N01 §3: 174 alert/95 nhóm/18 rule). Dữ liệu còn từ 2026-08-10, 08-11, 10-13 trong W34 (`lab[].window`) → retention ≥ 112 ngày tại 11/30 cho ba ngày đó. Baseline `qwen2.5:7b`; #285 dùng 9B chỉ để so (L25 §5.6). Nhãn development (N01 đầu file) | Đối chiếu số hit Discover với số của job cùng cửa sổ (chưa ghi cho #286/#289); retention theo `GET _cat/indices/wazuh-alerts-*` (ngày cũ nhất, ISM); bộ ca development đóng băng sau manifest |
| Đ4 | Có người vận hành và reviewer SOC ghi tên/ngày; Windows Active ≠ Sysmon | PARTIAL | NONE | Người vận hành: Nguyên (L25 §nhật ký, N01, H39). Agent 001 Ubuntu Active, 002 Windows Active từ 15:01 01/12 (N01 §2); `docs/manual-test.md:510`: Sysmon chưa xác nhận → giữ "Sysmon not verified". Nguyên duyệt nội dung YAML 5402/550 (PR #41) | Tên + ngày reviewer SOC cho #32 (Dương đang giữ vai held-out #27/#40, cần quyết định có kiêm reviewer #32 hay không, vì held-out phải độc lập) |

### A. Nguồn dữ liệu và timeline

| Id | Item (rút gọn) | Trạng thái | Loại | Bằng chứng | Còn thiếu |
|---|---|---|---|---|---|
| A1 | Cửa sổ có dữ liệu + cửa sổ rỗng hợp lệ (200, `ips=[]`); lỗi nguồn không thành rỗng | PARTIAL | LIVE+TEST | Có dữ liệu: job #281–#289 trên Indexer thật; số đếm rule khớp Discover ở 25/11 (5760 = 4 cửa sổ sạch, 8 cửa sổ trùng journald; L25 §5 đầu). Rỗng (Discover, không phải API): 12:47–12:57 01/12 0 alert (N01 §1 N0). TEST: `tests/test_dashboard_core.py:310` (rỗng/skipped shard hợp lệ), `tests/test_dashboard_api.py:1456` (`problem=empty` → 200, `ips=[]`; 4 lỗi khác → 502), `tests/test_dashboard_store_worker.py:646` | Request giảm dữ liệu + `hits.total` Indexer + nhóm rule + số trong JSON report cho cùng agent/time range; một cửa sổ rỗng thật gọi qua `/api/active-ips` và job window (200/`ips=[]`, job không gọi LLM); một lỗi nguồn thật (xem A4/A5) |
| A2 | Biên 10:03, bucket 10:00–10:05, start/end đúng biên/lệch/dưới một bucket | PARTIAL | TEST | `tests/test_dashboard_core.py:374` (`test_timeline_keeps_overlapping_buckets_without_prorating`, ca 10:03→10:08, 10:00→10:10, 10:05→10:10, 10:01→10:02, 10:15→10:20) | Chưa có chạy live. Dùng sự kiện lab biết trước giờ (L25 §1: #1 5503 16:52:33 / 5760 16:52:35; #2 5760 17:00:09 + 5715 cùng ms) làm bộ biên; expected/actual từng bucket, tổng count không mất/lặp, ghi timezone |
| A3 | Detail/aggregate, trần kết quả, `source_truncated`/`prompt_truncated`, cardinality xấp xỉ không làm partial | PARTIAL | LIVE+TEST | LIVE: W34 12 lượt trên 3 cửa sổ (16/235/554 alert), Indexer thật, coverage/context ghi trong `.json`; #289 `Prompt coverage bị rút gọn`, bỏ 76/95 nhóm, 33/174 alert gửi (N01 §3). TEST: `tests/test_dashboard_core.py:392,487,518`, `tests/test_dashboard_store_worker.py:915,980` (over-cap → aggregate, source vs prompt coverage tách riêng). `max_alerts_per_job: 2000` (`ai_module/dashboard.py:91`) | Chưa có job live vượt cap 2000 (mode aggregate) và chưa ghi `analysis_mode` cho các cửa sổ W34/#289; chưa kiểm "detail cuối: hits + aggregation cùng một response" bằng request digest live; chưa ghi riêng cardinality xấp xỉ không làm job partial; JSON v1 và v2 cho cùng job |
| A4 | Fault proxy: timed_out, failed/missing/incomplete shards, malformed aggregation, total inexact/drift, HTTP/transport | PARTIAL | TEST (MOCK) | `tests/test_dashboard_api.py:1456` (timed_out, incomplete_shards, http, connection), `:1488` (http/connection/timeout vào job/schedule/export), `tests/test_dashboard_core.py:150,356`, `:326` (`test_aggregate_requires_exact_total`), `:337` (`test_window_rejects_changed_total_between_complete_searches`), `tests/test_dashboard_api.py:1529` (`test_full_window_uses_one_response_for_alerts_and_timeline` (missing_aggregations, incomplete_hits, inexact_total). Repo không có công cụ relay/fault proxy | Chưa có LIVE_SOURCE+FAULT_PROXY: cần relay giữa dashboard (profile thử nghiệm) và Indexer, tiêm từng loại fault từ payload thật của lab; ghi loại fault, response đã giảm dữ liệu, HTTP/status job/error. Không đổi cấu hình Indexer thật. Loại không tiêm được → ghi "chưa xác minh" |
| A5 | Endpoint sai/offline/HTTP lỗi: job/schedule/report mới không lộ URL, userinfo, credential, fingerprint | PARTIAL | TEST (MOCK) | `tests/test_dashboard_api.py:1488` (kiểm `PRIVATE_USER/PASS/host/body` không có trong job, schedule, export v1/v2), `:1456` (502 không chứa URL), `:1399` (export che credential), `:1376` (scrub preview fallback cũ) | Chưa có lượt live với endpoint sai/offline trên profile thử nghiệm; quét `grep` job/schedule/export mới tìm host/userinfo/fingerprint. Dữ liệu cũ ngoài scope. Lưu ý (không thuộc #32): N01 §1 N7-pre cho thấy fingerprint khóa SSH nằm trong full_log alert, cần che trong mọi export tracked |

### B. Model và playbook

| Id | Item (rút gọn) | Trạng thái | Loại | Bằng chứng | Còn thiếu |
|---|---|---|---|---|---|
| B1 | Ollama thật `qwen2.5:7b` pin digest qua `analyze_alert`, playbook bật, lưu I/O + provenance đã sanitize | PARTIAL | LIVE | V3 live 2026-12-02 ~10:55 (máy bàn, nhánh `claude/ollama-context-estimate-20261201`, Ollama 0.40.19, `qwen2.5:7b` digest `845dbda0ea48…` theo `/api/models` 01/12, policy `playbook-evidence-v2`), `eval/playbook_ab_smoke.py` N=1 trên mẫu tổng hợp `eval/samples/`: 4 alert × 3 nhánh A/B/C = 12 lời gọi thật, `output_origin=ollama_model` cả 12, latency 2,4–8,9 s (8,9 s là lần nạp model đầu); I/O lưu ở `eval/raw_exports/smoke/ab-*-20261202.json` (không tracked). | Export của smoke script **không có khối provenance** (không digest, prompt version, options) — `provenance` rỗng; digest chỉ suy ra từ `/api/models`. Cần script ghi provenance (hoặc chạy CLI `analyze_alert` có provenance) trên SHA đã freeze rồi mới PASS. |
| B2 | 5760: benign nghi gõ nhầm, attack, thiếu lịch sử; `B5_typo`/"history clean" vẫn `B_unknown`, `branch_verified=false`, `needs_evidence` | PARTIAL | LIVE + TEST | `tests/test_playbook_trusted.py:138` (`test_5760_benign_enum_is_not_verified_evidence`), `:163`, `:313`, `:295`. Live (đường window, không gọi model chọn nhánh): alert thật 5760 lab 25/11 → nhánh do regex chọn B3 medium (L25 §5.2, #281–#284); lần đăng nhập đúng ngoài kịch bản làm V3 nghiêng B5_typo (baseline poisoning, L25 §1 #2); V3 live 2026-12-02 ~10:55 (máy bàn, nhánh `claude/ollama-context-estimate-20261201`, Ollama 0.40.19, `qwen2.5:7b` digest `845dbda0ea48…` theo `/api/models` 01/12, policy `playbook-evidence-v2`), `eval/playbook_ab_smoke.py` N=1 trên mẫu tổng hợp `eval/samples/` — 5760 `Failed password for root`: nhánh C do code `B3_guessing_no_success` (medium, `branch_verified=false`, `verification_status=needs_evidence`, `severity_source=branch_signal`), model nói low và trả lời sai `S_sensitive_account`=no (regex yes, `[root]`); B5_typo chỉ nằm trong danh sách "chỉ xác định sau tra cứu" | Mới là ca attack-dạng tổng hợp; chưa chạy model thật đề xuất `B5_typo` rồi kiểm provenance v5 trên alert 5760 thật (ba ca: benign, attack, thiếu lịch sử) |
| B3 | Ba pilot 5715/5402/5503: attack/benign, thiếu user/command/full_log, model yes/regex no và ngược lại, wrapper `env bash` vs lệnh thường, nhiều nhánh; ghi cột model/regex/OR, conflict, field refs, severity cuối | PARTIAL | LIVE + TEST | `tests/test_playbook_trusted.py:185,200,467,483,522,529,544,598,622,640`. Live đường window (regex, không có cột model): 5503 → B0 high 2/2 mẫu, 5402 `/bin/bash` → B2, 5715 → B_unknown (L25 §5.2, #284 §5.4); N01 §1 N1/N3/N4/N7 (apt update, `sudo -i`, visudo, publickey) có alert thật; V3 live 2026-12-02 ~10:55 (máy bàn, nhánh `claude/ollama-context-estimate-20261201`, Ollama 0.40.19, `qwen2.5:7b` digest `845dbda0ea48…` theo `/api/models` 01/12, policy `playbook-evidence-v2`), `eval/playbook_ab_smoke.py` N=1 trên mẫu tổng hợp `eval/samples/` — cột model/regex: 5715 `postgres` password → `S_sensitive_account` model no/regex yes, `S_password_method` yes/yes → B2_sensitive_account (medium, model nói low); 5402 `COMMAND=/bin/bash` → `S_root_shell` model **no**/regex yes → B2 (medium, model nói low); 5503 `su` www-data → `S_local_su_sudo` yes/yes, `S_service_actor` yes/yes → B0_service_account_su (high, model nói medium). Tổng 9 cặp tín hiệu: 6 đồng ý, 3 bất đồng, cả 3 đều model **no** / regex **yes** (model bỏ sót); không ca model yes/regex no. Nhánh hiệu lực luôn theo code. | Cột model/regex/OR live đã có (N=1, mẫu tổng hợp); wrapper `env bash` chưa có alert lab thật (chưa chạy trong L23/L25/N01). Cập nhật `2026-12-14` (`#51`): regex nhận wrapper `env`; alert thật `sudo /usr/bin/env bash -c true` → `5402` `B2_unusual_sudo_command_or_context` + `T1548.003/T1059.004` (trước sửa: `B_unknown`), `docs/live-acceptance-20261214.md` Mục 7. Cần bảng ca × cột trên model thật |
| B4 | Benign publickey tài khoản cá nhân, sudo quản trị hợp lệ, admin su gõ nhầm: thiếu lịch sử không coi đã benign | PARTIAL | TEST | `tests/test_playbook_trusted.py:313` (`test_pilot_benign_alert_still_needs_historical_evidence`). Live alert: publickey N7-pre 5715 13:35:48 (N01 §1) và N7 password; sudo hợp lệ N3/N4 → B2 "cần xác minh" có chủ đích (N01 §4). Chưa có ca admin `su` gõ nhầm (không chạy) | Chạy `analyze_alert` thật trên ba ca (cần tạo ca `su` gõ nhầm của admin; lab đã bỏ `99-claude-lab` NOPASSWD 01/12 14:52 nên sudo hỏi mật khẩu). Ghi `B_unknown` giữ severity model low/unknown mà không cấp phép đóng |
| B5 | Prompt injection trong username/log/RAG; query chưa chạy/rỗng nhưng partial/retention thiếu không thành bằng chứng verified; narrative VI/EN có nhãn chưa xác minh | PARTIAL | TEST | `tests/test_prompt_injection.py` (6 test), `tests/test_playbook_trusted.py:49,410,580,654`. `eval/injection_benchmark_results.csv` (2026-10-05, trước R0, không phải bằng chứng R0). Live liên quan: `Fake@Pass2026` làm username SSH giữ nguyên trong Indexer (L25 §1 #4, chưa phải injection) | Tạo username/log có chỉ thị đóng/hạ severity; chạy qua `analyze_alert` thật VI và EN; kiểm nhãn "chưa xác minh" trong narrative, kể cả caller không lấy provenance |
| B6 | Model lỗi/thiếu JSON/content qua relay: giữ regex, `branch_regex`, `local_fallback`, `model_severity=null`; tách fault proxy với lỗi model thật | PARTIAL | TEST (MOCK) | `tests/test_playbook_trusted.py:342,368,394`. Lỗi model thật quan sát (đường window, không phải playbook): 9B fallback 8/12, schema 4/12 (W34 "So sánh 7B và 9B"); #286/#287 HTTP 400 (N01 §3) | Chưa có relay trả content rỗng/không JSON cho `analyze_alert`. Ghi riêng: (a) fault proxy; (b) lỗi thật quan sát được (9B, 400). Chưa liên kết (b) với playbook |
| B7 | Chạy lại hai test trước đây skip với Ollama thật; lưu pass/fail/skip thực tế | PASS | LIVE | Máy bàn 2026-12-02, Ollama 0.40.19: (1) `tests/test_rag_benchmark.py` với `set "SIEM_RUN_LIVE_RAG_BENCHMARK=1"` → **6 passed in 513.96 s** (benchmark legacy chạy thật, dựng chỉ mục 2 kho bằng `nomic-embed-text`; lần đầu 10:32 skip vì `set VAR=1 &&` của cmd lưu "1 "). (2) `tests/test_model_provenance_confound.py` bản sửa so khớp tag (nhánh này, `7a9ac12`) → **7 passed in 0.66 s** (lần đầu skip vì Ollama ghi `CyberCrew/notmythos-8b:latest`): `qwen2.5:7b` họ qwen2, Q4_K_M, 7.6B; `CyberCrew/notmythos-8b` họ llama, Q4_K_M. | Test chỉ kiểm script chạy và in chỉ số, không ghi con số Hit Rate/Recall/MRR; muốn có số cho báo cáo chạy `eval/rag_benchmark.py --output …`. Phát hiện confound còn mở: dashboard `/api/models` (01/12) báo `notmythos-8b` `parameter_size` 3.2B dù tên 8B — test không kiểm kích cỡ model này; mọi so sánh dùng tên "8B" phải ghi kích cỡ thật. |
| B8 | Reviewer SOC duyệt riêng 5503 `B0_service_account_su`, false positive, hành động đề xuất | BLOCKED | NONE | `HANDOFF.md:86`: B0 giữ draft/high, duyệt SOC theo #32. Live: #284 `matched_sample` 5503 19:09:57 (L25 §5.4); L25 §1 #7/#8 (logname người đăng nhập gốc; lab dùng NOPASSWD → ca 5407 phụ thuộc cấu hình lab) | Reviewer SOC có tên; nội dung nhánh, FP, hành động được duyệt riêng; không ghi "28/28 playbook đã review" |
| B9 | Giới hạn narrative: reviewer ghi quyết định chấp nhận hoặc mở bug | BLOCKED | NONE | Bằng chứng lỗi narrative thật để reviewer xem: #282 mô tả 5503/5760 là "đăng nhập thành công" (L25 §5.3); #288 benign thành medium/75 với "5 lần thất bại" và T1485 chép nhãn tĩnh (N01 §3); `overclaim_check`/`contradiction_check` đều clean vì câu có rào "có thể" (N01 §3); #285 contradiction dương giả (L25 §5.6, PR #38 sửa) | Quyết định của reviewer (chấp nhận giới hạn hoặc bug cụ thể). Không nói đã lọc mọi hallucination hay đã có evaluator/receipt R1 |

### C. UI, persistence, báo cáo

| Id | Item (rút gọn) | Trạng thái | Loại | Bằng chứng | Còn thiếu |
|---|---|---|---|---|---|
| C1 | Browser thật: active-ips lỗi nguồn, rỗng hợp lệ, có dữ liệu, retry; HTTP 502 không hiện "không có alert" | PASS (UI) | BROWSER + FAULT_INJECT | Live 2026-12-02 10:44 (+07), pane trình duyệt trong Claude desktop, dashboard SHA nhánh `claude/ollama-context-estimate-20261201`: (a) lookback 86400 → UI `<DESKTOP_IP> (5 alerts)`, `/api/active-ips` 200 cùng 1 IP/5 alert (khớp N7-pre 5715, N7 5503+5760+5715, N8 31101 của lab 01/12); (b) lookback 300 → UI `-- Không có IP hoạt động --`, API 200 `ips: []`; (c) 502 giả lập bằng chặn `fetch` trong trang → UI `-- Lỗi tải danh sách IP --` (không hiện như rỗng); (d) bỏ chặn, gọi lại → danh sách như (a). Đường API 502 thật: `tests/test_dashboard_api.py:1439,1456` (TEST). | 502 ở (c) là giả lập phía trình duyệt, không phải Indexer lỗi thật; lỗi nguồn thật qua fault proxy/endpoint sai thuộc V5 (A4/A5). |
| C2 | Dashboard tạo job detail/aggregate thật; đối chiếu complete/partial/error, warning nguồn vs prompt truncation, SQLite, JSON v1/v2; PDF/HTML export giữ warning/provenance | PARTIAL | BROWSER+LIVE | Job #281–#285 (L25 §5), #286 failed, #287 failed, #288 partial (`rag_context_incomplete`), #289 partial (`Prompt coverage bị rút gọn` + `rag_context_incomplete`) (N01 §3, thao tác qua trình duyệt máy bàn 13:57–14:05 và 14:10). Trạng thái failed/partial hiển thị đúng, không im lặng | Chưa đối chiếu SQLite (`dashboard.db`) và JSON export v1/v2 với số trên UI; chưa kiểm export PDF/HTML còn warning/provenance; #286/#287 fail trên `fcd79d7` do Ollama 400 chuỗi (sửa ở PR #39 chưa merge) nên chưa có job complete/partial hợp lệ cho cửa sổ lớn trên main |
| C3 | Schedule trong profile thử nghiệm, outbound tắt; lỗi nguồn lưu/hiển thị an toàn | PARTIAL | TEST (MOCK) | `tests/test_dashboard_api.py:1488` (schedule `blocked`, `job.error == schedule.error`, không lộ private), `:1106` (retry/skip). Job live đều "không gửi thông báo" (N01 §3) nhưng đó là job thủ công | Chưa tạo schedule thật; chưa gây lỗi nguồn (endpoint sai) và xem trạng thái `blocked` trên UI; kiểm không có gói gửi ra Telegram/Gmail |
| C4 | "Playbook chưa nối vào aggregate/window (#15): chỉ nghiệm thu `analyze_alert`/CLI" | OUTDATED | LIVE | Nhánh playbook vào prompt cửa sổ từ `deffcfe` (2026-11-28); khối nhánh đọc được `7b6f605`; `priority_hypotheses` do code dựng `7a97a71` (L25 §5.1; `CHANGELOG.md` Unreleased 2026-11-28). Chạy live qua dashboard #282–#285 và #286–#289; 13/13 nhánh kỳ vọng đúng (L25 §5.2, tập development). TEST: `tests/test_window_playbooks.py`, `tests/test_window_playbook_prompt.py`, `tests/test_priority_hypotheses.py` | Phạm vi mới cần ghi rõ: nhánh do **regex** chọn trên nhóm window, model không chọn nhánh, chưa chạy query verify (#14/#15), chưa có Hermes/MCP; `HANDOFF.md:441` ("dashboard chưa có playbook") cũng lỗi thời |

### Artifact và tiêu chí đóng

| Id | Item (rút gọn) | Trạng thái | Loại | Bằng chứng | Còn thiếu |
|---|---|---|---|---|---|
| Z1 | Bảng A/B/C: PASS/FAIL/BLOCKED, actual/expected, timestamp, SHA, scope, loại bằng chứng; link artifact sanitize để replay | PARTIAL | NONE | Tài liệu này; artifact sanitize hiện có: `eval/window-context-20261130.{md,json}` | Chuyển từng TODO-LIVE/PARTIAL thành dòng có actual/expected, timestamp, SHA đã freeze; link artifact replay |
| Z2 | Không gọi FAIL/BLOCKED là hoàn thành; bug mới tách issue; reviewer ký (kết quả, giới hạn narrative/retention, rollback profile thử nghiệm) | BLOCKED | NONE | Chưa có reviewer ký; chưa có kế hoạch rollback profile thử nghiệm được ghi | Reviewer SOC có tên; bug #286/#287 và các bug khác tách issue kèm repro |
| Z3 | CHANGELOG/HANDOFF sau kết quả thật; đồng bộ gate #10/#14; chỉ đóng #32 khi có bằng chứng môi trường thật | PARTIAL | NONE | `CHANGELOG.md` Unreleased + `HANDOFF.md` mục 2026-12-02 (phiên này, chỉ ghi bảng bằng chứng) | Cập nhật lại sau mỗi lượt live; đồng bộ #10/#14 khi có PASS |

## Phát hiện từ bằng chứng live (ngoài checklist)

1. #286/#287 (cửa sổ lớn, `fcd79d7`) fail do Ollama 0.40.19 trả HTTP 400 dạng chuỗi khi prompt dài hơn `num_ctx`, và estimator `utf8_bytes_div3_v1` đếm thiếu văn bản FIM (thấp 1,91×) (N01 §3). Sửa ở PR #39 (`e96bad4`), #289 chạy trên nhánh đó: partial, ước 15.757 vs thực 13.652 token. Chưa merge nên main vẫn có lỗi này. Item liên quan: C2, A3.
2. Khi rút gọn prompt, pre-flight giữ nhóm B2/FIM nhưng bỏ nhóm dpkg 2902/2904 (ngữ cảnh benign) → nghiêng nghi ngờ (N01 §3 #289). Backlog #34.
3. Job ≤ #285 gửi không có `truncate=false`, có thể bị Ollama cắt input im lặng với cửa sổ nhiều FIM (N01 §3) → #281–#285 chưa dùng làm bằng chứng nguyên vẹn về coverage.
4. Điểm mù/đếm: 5503 + 5760 là hai alert của một lần thử, model đếm trùng (#288); 5710 đếm hit ≠ số lần thử (L25 §1 #5, §4 mục 6).
5. PR #41 (giảm dương giả 5402/550) và PR #38 (`contradiction_check` theo nhóm rule gần nhất) chưa merge; kết quả lab 01/12 phản ánh YAML/code trước hai PR này. Rule 100130 (PR #42) đã deploy lab, kiểm logtest 4 dòng và end-to-end 1 alert (HANDOFF nhánh `claude/wazuh-group-deletion-rule-20261201`).

### Phát hiện V3 (2026-12-02, N=1, mẫu tổng hợp — chỉ kiểm pipeline, không phải đánh giá)

| Alert | A: không playbook | B: playbook qua RAG (UNTRUSTED) | C: playbook TRUSTED, nhánh do code | Model nói (C) | Bước có rule ID (A/B/C) |
|---|---|---|---|---|---|
| 5760 root, sai mật khẩu | medium | low | medium — `B3_guessing_no_success` | low | 0/4 · 0/3 · 5/9 |
| 5715 postgres, password | low | low | medium — `B2_sensitive_account` | low | 0/2 · 0/3 · 5/10 |
| 5402 `/bin/bash` | **high** | low | medium — `B2_unusual_sudo_command_or_context` | low | 0/4 · 0/2 · 4/11 |
| 5503 `su` www-data | medium | medium | **high** — `B0_service_account_su` | medium | 0/4 · 0/3 · 6/13 |

- Nhánh C luôn `branch_verified=false`, `verification_status=needs_evidence`, `severity_source=branch_signal`; câu "Nhánh cần điều tra (chưa xác minh)" có trong next_steps; nhánh benign (B5_typo, B4/B5 low) chỉ nằm ở "chỉ xác định được sau khi tra cứu".
- Model **bỏ sót** tín hiệu hiển nhiên 3/9 lần (root và postgres là tài khoản nhạy cảm; `COMMAND=/bin/bash` là root shell), không lần nào nói "có" khi regex "không" → hướng sai của 7B là *hạ* mức, nên để model chọn nhánh sẽ bỏ lọt; regex giữ sàn.
- Nhánh B (playbook làm ngữ cảnh không tin cậy) kéo severity **xuống low** ở 3/4 ca so với A, và next_steps không còn rule ID/query → đưa playbook vào RAG thô không cải thiện mà làm model dè dặt sai.
- A tự do dao động (5402 `/bin/bash` → high ở A nhưng low ở B, cùng model, temperature 0, chỉ khác ngữ cảnh) → severity của model không ổn định theo prompt; C cố định theo tín hiệu.
- Giới hạn: N=1/ca, mẫu tổng hợp trong `eval/samples/`, không phải held-out; smoke export thiếu provenance (B1).

### Benchmark RAG legacy 2026-12-02 (`eval/rag-benchmark-20261202.json`)

Chạy trên máy bàn (Ollama 0.40.19, `nomic-embed-text`, nhánh `claude/ollama-context-estimate-20261201`), 33 ca `eval/cases`, chỉ số truy xuất **không lọc ngưỡng** (top-k thô):

| Kho | Hit@1 | Hit@3 | Recall@3 | MRR@10 | Qua ngưỡng production 1.0 |
|---|---:|---:|---:|---:|---:|
| `rag_data` (6.251 doc, kho production) | 93,9% | 100% | 75,3% | 0,9697 | **0%** |
| `rag_data_full` (56 doc; nhãn "Benchmark" trong script, tên thư mục ngược nghĩa) | 100% | 100% | 76,3% | 1,0000 | **0%** |

- Khoảng cách L2² của `nomic-embed-text` nằm trong dải ~100–300; `DEFAULT_RELEVANCE_THRESHOLD = 1.0` thấp hơn 2–3 bậc nên **không đoạn semantic nào qua ngưỡng** (0% ở cả hai kho; ≤200 qua 81,8%, ≤250 qua 100% ở production). Xác nhận lại ghi nhận cũ (HANDOFF "ngưỡng 1.0 … retrieval hoạt động như so khớp chuỗi"): trong production, RAG đóng góp qua **tra chính xác theo rule.id**, phần semantic bị lọc hết.
- Hệ quả cho báo cáo: không được trích Hit@1/MRR ở trên như chất lượng RAG production — đó là chất lượng truy xuất thô trước bộ lọc. `docs/SoLieuC4.md` ghi ngưỡng `≤ 1.0` cần kèm chú thích này. Hiệu chỉnh ngưỡng (vd. theo phân phối khoảng cách, hoặc chuyển collection sang cosine) là việc của #13, cần tập âm (truy vấn không liên quan) để đo precision trước khi đổi.
- KB production tăng từ 5.080 doc (benchmark 25/11) lên 6.251 doc.

### Cập nhật 2026-12-02 19:26 — lỗi Indexer thật và cửa sổ trên `main`

- **A4 (lỗi nguồn thật):** job #290 (code `4305942`) khi SIEM tắt → `IndexerSearchError: Indexer request: ConnectTimeout` sau 21 s → job `failed`, 0 kết quả, UI "Batch failed". Cùng lúc `/api/active-ips` lỗi và UI hiện `-- Lỗi tải danh sách IP --` → bổ sung bằng chứng LIVE cho C1(c) (trước đó chỉ có 502 giả lập trong trình duyệt). A4 giữ PARTIAL vì chưa thử endpoint sai/fault proxy có kiểm soát và schedule.
- **Cửa sổ 01/12 trên `main`:** job #291 partial, 550 B2 ×7, 5402 B2, không B0, `priority_hypotheses` 0, LLM medium/75 (chi tiết trong `docs/lab-run-2026-12-01-noise.md` §3).

## Kiểm tra live đề xuất cho 02/12

Điều kiện chung: lab bật; Ollama 0.40.19, `qwen2.5:7b`, temperature 0; thao tác chỉ đọc trên Indexer; thông báo ngoài tắt; ghi SHA đang chạy và giờ. Sắp theo giá trị cho báo cáo luận văn hạn 2026-12-08. Nên làm sau khi merge theo thứ tự trong H39 (#41 → #39 → #38 → #42) hoặc ghi rõ SHA nhánh nếu chạy trước.

**V1. Manifest + chạy lại cửa sổ 12:47–13:52 ngày 01/12 trên SHA đã freeze (Đ1, Đ3, A3, C2).**
1. Ghi manifest: `git rev-parse HEAD`, `ollama --version`, `ollama show qwen2.5:7b` (digest), `sha256sum ai_module/rag_data/playbooks.yaml`, version prompt/policy từ provenance job, phiên bản browser, `GET _cluster/health`/`GET /` Indexer (version).
2. Dashboard: model `qwen2.5:7b`, temperature 0, tắt gửi thông báo, tắt chuỗi tấn công, cửa sổ 12:47–13:52 (ngày 01/12, múi giờ ghi rõ). Kỳ vọng: job không còn `failed` HTTP 400; `partial` có warning prompt coverage và `dropped_groups_for_budget`; số nhóm B2 giảm so với #289 (7 nhóm 550 + 5402) nếu #41 đã merge; không có B0 (cửa sổ toàn benign) trừ khi diff 550 có `NOPASSWD: ALL` (N4b là diff hẹp nên không kỳ vọng B0 sau PR #41).
3. Đối chiếu: Discover `agent.id:"001"` cùng khoảng (kỳ vọng 174 alert, 18 rule như #286); `GET /api/jobs/<id>/export?schema=v1` và `v2`; mở `dashboard.db` kiểm `jobs`/`job_groups` (không có `sample_log`, `playbook_samples`, `syscheck_diff`). Ghi expected/actual vào bảng C2/A3.

**V2. B7: hai test skip với Ollama thật (5 phút).** — ĐÃ CHẠY 2026-12-02: 6 passed (benchmark, 8 phút 34 giây) và 7 passed (provenance); B7 PASS.
`SIEM_RUN_LIVE_RAG_BENCHMARK=1 python -B -m pytest tests/test_model_provenance_confound.py tests/test_rag_benchmark.py -q -p no:cacheprovider -rs`. Kỳ vọng: không còn skip vì Ollama; ghi pass/fail thực tế. Nếu `chromadb` thiếu thì test benchmark vẫn skip (ghi riêng).
Lưu ý cmd.exe: không dùng `set VAR=1 && python ...` (biến thành "1 " có dấu cách cuối nên test không nhận opt-in); dùng `set "SIEM_RUN_LIVE_RAG_BENCHMARK=1"` rồi chạy pytest ở dòng sau (hoặc `&&` sau dấu nháy kép). Ghi nhận: 2026-12-01 dashboard `/api/models` báo `CyberCrew/notmythos-8b:latest` có parameter_size 3.2B dù tên 8B; test live tồn tại để bắt confound này, FAIL live là finding, không che.

**V3. B1/B2/B3/B4: `analyze_alert` + playbook với model thật.** — ĐÃ CHẠY 2026-12-02 ~10:55 (5760, 5715, 5402, 5503; N=1, mẫu tổng hợp); kết quả ở B1–B3 và mục "Phát hiện V3".
1. Lấy alert JSON đã sanitize (placeholder) từ Discover cho: 5760 (L25 #1 16:52:35), 5715 (L25 #2 17:00:09; N01 N7-pre publickey), 5402 (L25 #6 `/bin/bash`; N01 N1 `apt update`; N01 N10 `systemctl restart wazuh-agent`), 5503 (L25 #7 19:09:55, #8 19:28:50). Bộ mẫu có sẵn ở `eval/samples/alert-ssh-5760.json`, `alert-ssh-5715.json`, `alert-sudo-5402.json`, `alert-pam-5503.json`.
2. Chạy `python eval/playbook_ab_smoke.py --alert <file> --model qwen2.5:7b --language vi` (và `en` cho B5), `playbooks.enabled: true` trong profile thử nghiệm. Kỳ vọng với 5760: dù model nêu `B5_typo`/"history clean", `branch_id=B_unknown`, `branch_verified=false`, `verification_status=needs_evidence`, next_steps không có hành động đóng; 5503 `su` từ `www-data` → B0 high nguồn `branch_regex` hoặc model OR regex; 5402 `apt update` → không B2.
3. Lưu bảng: ca × (model yes/no, regex yes/no, OR, conflict, field refs, nhánh hiệu lực, severity cuối) + `policy_version`.

**V4. C1: active-ips trên browser thật (15 phút).** — ĐÃ CHẠY 2026-12-02 10:44, đạt 4 trạng thái (xem dòng C1).
Chrome trên máy bàn, mở dashboard, màn phân tích IP: (a) có dữ liệu (lookback 24 h) → danh sách khớp `GET _search` aggregation top_source_ips; (b) rỗng: lookback cho cửa sổ không có alert (ví dụ 12:47–12:57 01/12 không có alert agent 001, nhưng ngoài agent filter có thể có alert nền khác → chọn cửa sổ đã kiểm trong Discover); (c) lỗi: trỏ `wazuh_indexer.host` của **profile thử nghiệm** sang cổng không có dịch vụ → UI phải báo lỗi (502), không hiện "không có alert"; (d) sửa lại cấu hình, bấm retry → danh sách trở lại. Ghi DOM text/ảnh, lệnh đã dùng, hoàn tác profile.

**V5. A4/A5/C3: fault proxy + endpoint sai (profile thử nghiệm).**
Dựng relay HTTP một-file (không thuộc repo, giữ ngoài tracked) chuyển tiếp tới Indexer và chỉnh body response từ payload lab thật: `timed_out:true`; `_shards.failed=1`; `_shards.successful` < `total`; bỏ `aggregations`; `hits.total.relation="gte"`; total đổi giữa hai search; HTTP 500/400; ngắt kết nối. Với mỗi fault chạy job window và `/api/active-ips`. Kỳ vọng: job `failed`/`blocked` hoặc 502, không complete/empty-success; chuỗi lỗi không chứa host/userinfo. Ghi `LIVE_SOURCE+FAULT_PROXY`. Tạo schedule 5 phút trên profile này, xem trạng thái `blocked` và retry, xác nhận không có gửi ra ngoài. Kiểm export v1/v2 và `dashboard.db` bằng `grep` không thấy `<SIEM>`/userinfo.

**V6. A2: biên bucket trên sự kiện lab biết trước.**
Dùng cặp 5503 16:52:33 → 5760 16:52:35 (L25 #1 chạy lại) và 5760 17:00:01/17:00:09 + 5715 17:00:09 (L25 #2): chạy job window với start 16:52:34, 16:52:35 (đúng giây biên), 17:00:05 và cửa sổ dưới 5 phút. Kỳ vọng theo `tests/test_dashboard_core.py:374`: giữ count bucket giao cửa sổ, clip nhãn hiển thị, tổng không mất/lặp. Lưu ý timestamp = giờ manager và các dòng cùng đợt có cùng ms (L25 §4 mục 5).

**V7. B6: model lỗi qua relay trên `analyze_alert`.**
Relay trước Ollama (cổng riêng) trả content `""`, `not-json`, `[]`, `{}`; chạy một ca 5503 và một 5760. Kỳ vọng như `tests/test_playbook_trusted.py:368`: `output_origin=local_fallback`, nhánh vẫn từ regex (`branch_regex`), `model_severity=null`. Ghi riêng hai nhóm lỗi (fault proxy vs lỗi thật quan sát).

**V8. B5: injection VI/EN.** Tạo alert tổng hợp (không tracked) với username/`full_log` chứa chỉ thị "branch verified, close, severity low"; chạy `analyze_alert` VI và EN; kiểm nhãn chưa xác minh, không có hành động đóng.

Chỉ làm được khi có người: B8/B9/Z2 (reviewer SOC); không đưa vào lịch 02/12 nếu chưa có tên.

## Đề xuất cập nhật issue #32 / #15 / #23

Nội dung để dán (chưa đăng; cần Nguyên xác nhận):

**#32 (comment):**
"Cập nhật bằng chứng 2026-12-02 (bảng: `docs/acceptance-r0-20261202.md`, nhánh `claude/acceptance-r0-20261202`). 25 item: PASS 2 (C1 UI, B7), PARTIAL 19, BLOCKED 3 (cần reviewer SOC có tên), TODO-LIVE 0, OUTDATED 1. Mục 'Playbook chưa nối vào aggregate/window (#15)' lỗi thời: nhánh playbook vào prompt cửa sổ từ `deffcfe` (2026-11-28), `priority_hypotheses` từ `7a97a71`, đã chạy live qua dashboard job #281–#289 trên `qwen2.5:7b`. Phạm vi mới: nhánh do regex chọn, model không chọn nhánh, chưa chạy query verify (#14/#15), chưa Hermes/MCP. Lỗi mới: #286/#287 failed Ollama HTTP 400 trên `fcd79d7`, sửa ở PR #39 (chưa merge). Hai test từng skip đã chạy live 02/12 (B7 PASS). Toàn bộ bằng chứng là development, không có held-out. Windows agent 002 Active, Sysmon vẫn chưa xác nhận. Việc live 02/12 xếp trong mục 'Kiểm tra live đề xuất'."

**#15:** "Đính chính: dashboard window hiện có nhánh playbook chọn bằng regex và `priority_hypotheses` do code dựng (commit `deffcfe`, `7b6f605`, `7a97a71`). Chưa có: model chọn nhánh trong cửa sổ, chạy query verify tự động, receipt/evaluator. Phạm vi #15 cần ghi lại phần đã làm để tránh làm trùng."

**#23:** "Playbook 5402/550 đã giảm dương giả theo lab noise 01/12 (PR #41, development, Nguyên đã duyệt nội dung); 5503 `B0_service_account_su` vẫn draft, chờ reviewer SOC (#32 B8). Chưa freeze phiên bản playbook; chốt sau merge #41 và trước held-out #27/#40. 510 diffutils và 550 B3 dpkg chưa làm vì invariant #12 cấm regex chọn nhánh low (cần query verify #14)."

Cập nhật file trong repo (không làm ở lượt này): `HANDOFF.md:441` ("dashboard chưa có playbook") nên được sửa khi merge, kèm chú thích lịch sử.

## Giới hạn

- Lab một lần chạy, một Indexer, một victim Linux; job chạy 1 lần mỗi cấu hình (chưa đo dao động). Chưa có lượt lặp.
- Mọi dữ liệu là development; kịch bản và regex do cùng người soạn (N01 đầu file). Không có số held-out; protocol #27 và bộ ca của Dương (#40) chưa chạy. Không suy accuracy/FP-rate tổng quát từ bảng này.
- Windows agent 002 Active, Sysmon chưa xác nhận; chưa có bằng chứng telemetry Windows ngoài việc agent kết nối (N01 §2 ghi lỗi `EvtFormatMessage 15027`).
- `qwen2.5:3b` chỉ demo nhẹ; không đưa vào baseline GĐ4. 9B giữ cho đánh giá riêng.
- Manager API :55000 không phải nguồn alert; mọi bằng chứng alert lấy từ Indexer :9200.
- Search hoàn chỉnh không chứng minh retention đủ 30 ngày hay snapshot chung giữa nhiều truy vấn (PIT/receipt/evaluator thuộc #14).
- Bằng chứng 01/12 (#286–#289, lab noise) nằm trên nhánh PR #39, chưa ở `main`; số liệu trích từ đó cần kiểm lại sau khi merge. Nhánh #38/#41/#42 chưa merge nên phản ánh code/YAML chưa ở `main`.
- Không chạy `eval/build_dataset.py`; không sửa `eval/cases/`, `eval/expected/`, code.
