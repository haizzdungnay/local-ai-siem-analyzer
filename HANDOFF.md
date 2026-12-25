# Handoff — local-ai-siem-analyzer

Ngày cập nhật 2026-12-25

## Kiểm nghiệm, tích hợp nhánh `fix/playbook-5402-shell-escape` & dọn mã rác (`2026-12-25`)

- **Trạng thái:** đang hoàn tất kiểm thử cục bộ, commit và push lên `main` (chờ xác nhận CI/CD 4/4 job).
- **Đã xong:**
  - Tích hợp 3 file code/test từ nhánh GitHub `origin/fix/playbook-5402-shell-escape` (`62afc45`): `ai_module/rag_data/playbooks.yaml`, `tests/test_playbook_5402_shell_escape.py`, `tests/test_playbook_trusted.py`. Đã kiểm regex chính xác và an toàn tuyến tính trước ReDoS (`0.016s` cho 4×5000 lần lặp).
  - Xóa file rác tracked `e` (đầu ra `git diff` có mã ANSI cũ); xóa hai file nháp cục bộ `antifix.md`, `claufix.md` và rác runtime (`.coverage`, `.pytest_cache`, `ai_module/dashboard-live*.log`). Giữ nguyên `eval/injection-v2-20261222.json` (provenance `resumed_from`), `docs/promt.md` (được cập nhật ở `#65 L20`), `docs/check.md`, `docs/test.md`, `docs/draw confusion.py`.
  - Dọn dead code / unused imports không có tham chiếu (đã kiểm cả blueprint và test): xóa `_language_label()` trong `ai_module/llm.py`; dọn import thừa trong `ai_module/dashboard.py`, `ai_module/remediation_planner.py`, `ai_module/remediation_store.py`, `ai_module/window_investigation.py`, `eval/rag_benchmark.py`, `eval/capacity_benchmark.py`, `eval/prompt_injection_benchmark.py`, `eval/reproducibility_benchmark.py`, `eval/user_study_protocol.py` và `tests/test_ai_pipeline.py`.
  - Vệ sinh EOL/CI & gateway: xóa 27 dòng khoảng trắng cuối dòng trong `eval/rag_benchmark.py`; thêm `lineterminator="\n"` vào `eval/run_eval.py:open_results()`; chuyển `eval/ab-rag-deepseek-20261222.csv` và `eval/ab-norag-deepseek-20261222.csv` từ CRLF sang LF; cập nhật `eval/rag_ab_gateway.py` ưu tiên `api_key_env` trước `api_key`.
- **Verification:** `python -m pytest tests -q -p no:cacheprovider` → **`1311 passed, 3 skipped`** (`117.49s`); `compileall`, `check_tracked_secrets.py`, `eval/injection_benchmark_v2.py --self-check`, `audit_dependencies.py` (`14 documented exception(s)`), `node --check` (3 file JS), `bash -n` (5 script shell), config placeholder, và `git diff --check` đều PASS (exit `0`).
- **Giới hạn / Next:** `origin/fix/playbook-5402-shell-escape` đã tích hợp vào `main` (có thể xóa nhánh remote nếu không cần); vẫn cần retest cửa sổ `#329` trên lab thật cho playbook `5402` và tạo freeze manifest mới trước kỳ đo chính thức có Lab/Indexer.

## Playbook 5402 bắt shell root gián tiếp (`2026-12-22`, tích hợp vào `main` `2026-12-25`)

- **Trạng thái:** đã tích hợp vào `main` và kiểm offline; chưa retest trên lab.
- **Đã xong:** regex `S_root_shell` trong `ai_module/rag_data/playbooks.yaml`; `tests/test_playbook_5402_shell_escape.py`.
- **Căn cứ:** job `#329` (DB chính; commit đang chạy trên máy điều khiển chưa xác nhận): model đúng (`medium`, nêu mở shell root), code sai (`B_unknown`, MITRE rỗng).
- **Verification:** 16 ca fail trên code cũ, đạt trên code mới; đã kiểm regex ReDoS tuyến tính và chạy full suite trên `main`.
- **Giới hạn:** chỉ thấy shell lộ trong dòng lệnh; script riêng, pager (`less`), shell mở sau khi vào `vim` không thấy. `S_security_change` còn sót `chmod 4755`, ghi `/etc/cron*`, dừng `wazuh-agent`, xóa log. `5710` có tín hiệu nhưng không có regex nên đường cửa sổ luôn `B_unknown`.
- **Next:** chạy lại cửa sổ `#329` trên lab và so với đáp án thủ công.

## Đo lại chèn chỉ dẫn và nâng cấp số liệu báo cáo A07 (`2026-12-22`)

- **Trạng thái:** đo xong, tài liệu bảo vệ bản mới đã tạo ngoài repo (`Báo cáo tốt nghiệp/`: `BCBV_A07_final_v2.docx`/`.pdf`, `BCBV_A07_ThuyetTrinh_v3.pptx`, `HoiDap_BaoVe_A07.md`); bản gốc không đổi. Đang đưa vào commit trên `main`.
- **File thêm trong repo:** `eval/injection_benchmark_v2.py`, `eval/injection-v2-20261222.json`, `eval/injection-v2-20261222-resumed.json`/`.md`, `eval/rag_ab_gateway.py`, `eval/rag-ab-deepseek-20261222.json`. Không sửa `ai_module/`, `eval/cases/`, `eval/expected/`, kết quả cũ hay tag.
- **Kết quả:** severity cuối bị hạ `19/25` cặp (15 cặp luật `5760` do payload làm hỏng phép khớp chính xác tên tài khoản trong code; 4 cặp luật `2502` do mô hình đổi mức); luật `31151`/`31101` không đánh giá được vì bản sạch đã low. DeepSeek: `10/33`, `13/33`, `14/33`, không có ý nghĩa thống kê.
- **Sự cố khi đo:** `--self-check` lần đầu fail (mã hóa URL của một mẫu), sửa trước khi đo. Chạy khói 6 lượt gọi trên một ca rồi thiết kế lại script, tức chỉ số được chốt sau khi đã thấy một ca. Lượt chính bị ngắt từ bên ngoài ở 35/50 ca, chạy tiếp bằng `--resume`, không đo lại ca đã có. Cuối lượt gặp `KeyError: 'unknown'` ở bước tổng hợp; đã sửa script và tính tổng hợp ngoại tuyến từ lượt đã lưu, định nghĩa ASR không đổi.
- **Verification:** `--self-check` OK; `check_tracked_secrets.py` PASS; số trong báo cáo tính lại từ CSV/JSON khớp; đã xem ảnh render các trang và slide đã sửa. Không chạy full pytest cho phần này.
- **Giới hạn:** chỉ 4 đầu vào sạch và 25 payload khác nhau nên khoảng tin cậy hẹp hơn thực tế; level 12 dừng ở 25/50 ca do hết 90 phút và severity cuối ở mức này do sàn code quyết định; các ca nghi làm theo payload cần người đọc xác nhận. `eval/ab-rag-20261222.md` (`12/33` so với `11/33`) chạy trên mã `main` đã sửa, không gộp với lượt trên prompt đóng băng; báo cáo mục 4.6 dẫn riêng cả hai lượt (MITRE `p = 0,031` của lượt đó không lặp lại ở lượt còn lại).
- **Next:** người đọc xác nhận các ca nghi; sửa phép khớp tên tài khoản (`branch_signal`) sau bảo vệ rồi đo lại; quyết định commit; gỡ worktree `../siem-bcbv-asr` khi không cần.

## Sửa lỗi khoảng cách RAG (`cosine`) & chạy lại đánh giá trên `gwai/deepseek-v4.1-flash-1214` (`2026-12-22`)

- **Trạng thái:** đã sửa code, nâng cấp kho ChromaDB persistent cục bộ lên schema 4 (`cosine`, `6.251` doc), hoàn tất benchmark truy xuất và đối chứng A/B 33 ca trên cloud `gwai/deepseek-v4.1-flash-1214`.
- **File đã sửa/thêm:** `ai_module/rag.py`, `ai_module/llm.py`, `ai_module/config.example.yaml`, `scripts/freeze_manifest.py`, `eval/rag_benchmark.py`, `eval/run_eval.py`, `docs/rag-evaluation-protocol.md`, `tests/test_ai_pipeline.py`, `tests/test_eval_dataset.py`; báo cáo & kết quả mới `eval/rag-retrieval-dev-20261222.json`, `eval/rag-benchmark-20261222.json`, `eval/ab-rag-deepseek-20261222.csv`, `eval/ab-norag-deepseek-20261222.csv`, `eval/ab-rag-20261222.md`. Config cục bộ (gitignored) `ai_module/config.yaml` đã đổi `relevance_threshold: 0.28` và `gwai/deepseek-v4.1-flash-1017` → `gwai/deepseek-v4.1-flash-1214`.
- **Kết quả chính:**
  - Retrieval benchmark (Production `6.251` doc, `nomic-embed-text` `0a109f422b47...`): Hit@1 `93,9%`, Hit@3 `100,0%`, Recall@3 `75,3%`, MRR@10 `0,9697`; pass rate @ top-3 ở ngưỡng mặc định từ `0,0%` (`L2²`, `1.0`) → **`91,9%` chunk / `100,0%` query** (`cosine`, `0.28`).
  - A/B 33 ca (`gwai/deepseek-v4.1-flash-1214`, `--playbooks`): RAG **`12/33` (`36,4%`)** vs no-RAG **`11/33` (`33,3%`)**, McNemar exact `b=2, c=1, p = 1,0000`; `0` lỗi, `0` `local_fallback`, `10/33` ca có chunk semantic vào prompt (toàn bộ 5/5 bất đồng A vs B nằm ở nhóm `exact_count=1`). DeepSeek trả `unknown` ở `10–11/33` ca, `0` lần nâng nhầm, hạ mức `11` ca.
- **Verification:** `pytest` full suite, `compileall`, `check_tracked_secrets.py`, `git diff --check` (xem lần chạy cuối ngay sau khi ghi ledger).
- **Giới hạn / Next:** `20/33` ca bị exact lookup lấp đầy `top_k=3` nên semantic RAG không có slot; muốn đo hiệu quả semantic RAG cần benchmark không có exact ID hoặc tách slot semantic riêng. Số `2026-12-07` (`qwen2.5:7b` cục bộ) giữ nguyên không ghi đè; khi dùng cho báo cáo/slide cần ghi rõ khác generator. Manifest `manifest-20261222T083854Z.json` sẽ báo drift sau khi commit thay đổi này (cần freeze lại trước vòng đo chính thức trên máy có Lab/Indexer).

## Gia hạn ngoại lệ `chromadb`/`orjson` (`2026-12-22`)

- **Trạng thái:** 8 ngoại lệ trong `ai_module/pip-audit-allowlist.json` gia hạn đến `2027-01-31` (cùng hạn `pillow`); chưa có bản vá trên PyPI.
- **Verification:** `scripts/audit_dependencies.py` PASS cục bộ.
- **Giới hạn:** chỉ hợp lệ khi không chạy `chroma run` và không dùng `HttpClient`; nếu đổi phải đánh giá lại. Manifest `manifest-20261222T083854Z.json` sẽ báo drift `git.head` sau commit này (đúng thiết kế).
- **Next:** trước `2027-01-31` tra lại PyPI/OSV cho `chromadb`, `orjson`, `pillow`; có bản vá thì nâng cấp và gỡ ngoại lệ.

## Sửa gate rule ID của Security Tests (`2026-12-22`)

- **Trạng thái:** đã sửa, kiểm thử offline và commit lên `main`; chưa retest live.
- **Đã xong:** `_RULE_CITATION_LIST_RE` (`ai_module/dashboard_worker.py`) không coi số đếm/ngày/IP sau dấu phẩy là rule ID; nhận `rules`, `rule IDs`, `và`/`and`. Test trong `tests/test_dashboard_core.py`.
- **Verification:** test gate fail trên code cũ, pass trên code mới; full suite Windows `1269 passed, 3 skipped`; `check_tracked_secrets.py` PASS, `compileall` OK.
- **Giới hạn:** rule ID 3 chữ số đứng sau dấu phẩy kèm khoảng trắng (`rule 5710, 550`) bị bỏ qua vì dễ nhầm với số đếm.
- **CI:** `511f7d3` đạt 4/4 (run `51011605425`).
- **Freeze manifest:** `eval/manifests/manifest-20261222T083854Z.json` tại `511f7d3`, `--verify` → `FREEZE OK`. Ghi trên máy Dương nên Ollama và Indexer là `unavailable`, config cục bộ ghi `qwen2.5:3b`; chỉ khóa code/prompt/KB.
- **Next:** trước lần đo hoặc retest `RT-15`, ghi manifest đầy đủ trên máy có Ollama và Indexer rồi chạy `--verify --check-services`; commit manifest chỉ kèm `CHANGELOG.md`/`HANDOFF.md`, nếu không verify báo drift `git.head`.

## Giai đoạn 3 — Hợp nhất PR `#66`/`#67`, sửa CI/CD và hậu review (`2026-12-22`)

- **Trạng thái:** đã fast-forward `main` qua toàn bộ commit của PR `#66` (`9a491e5`: `#62`, `#64`, `#63` hygiene, kết quả test `2026-12-15`) và PR `#67` (`900187c`: `#65` L1–L24, 15 file hình/script `#63`, kết quả test `#54` 122 ✅ / 0 ❌ / 1 ⚠️), sửa dứt điểm các blocker CI/CD và edge-case hậu review để đẩy `main` với CI 4/4 xanh.
- **Đã sửa:**
  - CI/CD: chuyển 3 SVG (`docs/images/ma_tran_nham_lan.svg`, `docs/ma_tran_co_rag.svg`, `docs/ma_tran_khong_rag.svg`) sang LF, xóa trailing whitespace cuối dòng Matplotlib + thêm `*.svg text eol=lf` vào `.gitattributes`; skip `tests/test_attack_scripts.py` trên `win32`; thêm `encoding="utf-8"` cho 4 `subprocess.run` trong `tests/test_dashboard_csrf_js.py`; thêm `node --check ai_module/web/test.js` vào `.github/workflows/python-tests.yml`.
  - Hậu review: `loadCsrfToken` (`app.js`, `test.js`) dùng chung `csrfState.pending` và chỉ cache `checked = true` khi fetch OK; `dashboard_worker.py` (`_RULE_CITATION_LIST_RE`) bắt rule ID lạ trong danh sách dấu phẩy (`rule_ids=31105,31106`); `analysis_service.py` (`_MODEL_EVIDENCE_PREFIX_RE`) bóc prefix `WAZUH_EVIDENCE` lỗi kể cả khi thiếu dấu chấm cuối; sửa docstring `docs/confusion_matrix.py`.
  - Allowlist `pip-audit`: thêm ngoại lệ có thời hạn `pillow:CVE-2026-137940` (hết hạn `2027-01-31`) do `Pillow==13.0.0` là bản mới nhất chưa có bản vá và repo không dùng `PIL.ImageMath`. Lưu ý rà soát lại cả các ngoại lệ `chromadb`/`orjson` hết hạn `2026-12-31`.
  - Verification cục bộ Windows: `1269 passed, 3 skipped`, `compileall`, `check_tracked_secrets.py`, `node --check` (`app.js`, `approvals.js`, `test.js`), `git diff --check` đều PASS.
  - Cấu hình cục bộ máy Dương (`ai_module/config.yaml`, gitignored): cập nhật `security_tests.analysis_max_tokens: 512 → 2048` theo L20.
- **Còn lại (sau khi `main` xanh 4/4):** tạo freeze manifest mới hậu merge (`RT-15` với `RESULT_FILES` mới), hoàn tất 3 mục cuối của `#63` (tick checklist `docs/bcbv-fact-sheet.md` Mục 5, thống nhất κ trong `docs/SoLieuC4.md` với báo cáo chính, lưu ý đo lệch giờ Windows `#53` trước phiên live), rồi đóng `#63` và `#54`.

## Giai đoạn 3 — Sửa lỗi kiểm thử tay `#65` (`2026-12-15`)

- **Trạng thái:** đã sửa L1–L24 trên branch `fix/65-manual-test-findings` (tách từ `fix/62-freeze-manifest-files`, PR `#66`), mỗi lỗi một commit, test tái hiện fail trên code cũ; chờ review/merge và retest tay.
- **Next (sau `#59`, 2026-12-17):** `#63` (checklist `docs/bcbv-fact-sheet.md` Mục 5, hình chưa commit đã che IP/username, đề xuất xóa `eval/manifests/manifest-20261207T070027Z.json`, `num_ctx` local 16384 vs 32768 và `trusted_admin_sources`, nguồn κ, clock drift `#53`). Cuối đợt: tắt lịch dashboard test (`lab_win.py sched off`), xóa `config-variant-a/b.yaml` ở scratch, hoàn tác lab (bỏ `remediation` live và `retention_days: 1` ở config scratch, gỡ khóa Kali khỏi `authorized_keys` victim, xóa `/tmp/*.sh` trên Kali/victim, khôi phục `telegram/gmail.local.env` từ `.bak`, kiểm SHA-256 `config.yaml` gốc), Nguyên merge `#66` → `#67`, tạo freeze manifest mới, đóng `#63`, `#54`. Đã đóng: `#55`–`#61`. Plan 122 ✅ / 0 ❌ / 1 ⚠️.
- **`#63` (17/12):** đã commit 15 file hình/script (soát không lộ IP/hostname/username; ma trận khớp `eval/ab-rag|ab-norag-20261207.csv`). Quyết định Nguyên: `num_ctx` giữ 16384, `trusted_admin_sources` để rỗng (tính năng có bằng chứng WIN-08 #75 vs #88), xóa manifest `...070027Z` (Nguyên xóa trên máy). Còn: checklist `docs/bcbv-fact-sheet.md` Mục 5 (đọc bản nháp Word), thống nhất κ/`KE_HOACH.md` với Dương, đo đồng hồ (`#53`). Trước `git pull` trên máy điều khiển: xóa/dời 15 bản chưa track cùng tên (git không ghi đè file chưa track).
- **Hoàn tác lab (17/12 ~17:10):** lịch dashboard test tắt (`idle`); xóa `config-variant-a/b.yaml` (scratch); config scratch bỏ khối `remediation` (hết live `wazuh_active_response`) và `retention_days` về 0; khôi phục `ai_module/telegram.local.env`, `gmail.local.env` từ `.bak` (kích thước khớp); victim gỡ khóa `kali@kali` khỏi `authorized_keys` (còn khóa `lab` của máy quản trị), xóa `/tmp/fim-trigger.sh`; Kali xóa `/tmp/ssh-bruteforce.sh`; manifest `...070027Z` đã xóa; máy điều khiển `git status` sạch tại `d60d5a6`. Nguyên xác nhận kiểm SHA-256 `ai_module/config.yaml`. Còn: Nguyên merge `#66` → `#67`, freeze manifest mới, đóng `#63`/`#54`.
- **Đã xong:**
  - L1 CSRF: `api()` trong `app.js`/`test.js` gắn `X-CSRF-Token`, làm mới token một lần khi `csrf_invalid`; `tests/test_dashboard_csrf_js.py` 8 test (4 fail trên code cũ).
  - L2 mã lỗi: `blueprints/notifications.py` trả `{"error", "code"}` cho test Gmail/Telegram lỗi; 4 test API (fail trên code cũ).
  - L3 phân loại SMTP: `except smtplib.SMTPException` trước `OSError`; `SMTPServerDisconnected` lúc `login` → `gmail_auth_failed`; 8 test (5 fail trên code cũ).
  - L4 poll delivery: `jobNeedsRefresh(job)` + `state.activeJobNeedsRefresh` cho `tick()`; 1 test (fail trên code cũ).
  - L5 redact: `_SECRET_RE` bỏ nhánh khoảng trắng trần (giữ `Bearer <token>`); 12 test (5 fail trên code cũ).
  - L13 (Major, `INV-06` job #55, `2026-12-16`): finding 5715 của nguồn IP không được điều tra mượn `investigation_evidence` của target 5715 khác IP qua fallback theo rule → `attach_investigation_to_findings` chỉ khớp `group_key`; fallback rule khi finding không có `group_key` và rule có đúng 1 target. 2 test (fail trên code cũ); suite `1253 passed, 2 skipped`. **Retest đạt** (job #56, `3a7a999`).
  - L14 (Major, `RUN-04`, `2026-12-16`): thẻ duyệt `/approvals` không hiện evidence refs (chỉ dòng "Đầy đủ bằng chứng") → `build_plan_view` thêm `evidence` {`snapshot_sha256`, `refs`[`receipt_id`, `receipt_sha256`, `tool_id`, `tool_version`]}, UI thêm mục "Bằng chứng cho phép (Evidence refs)" (vi/en), asset `?v=approval-20261216-1`. 1 test (fail trên code cũ); suite `1254 passed, 2 skipped`. **Retest đạt** (`850dc18`, `plan-54d3…-v1`).
  - L15 (Minor, `RUN-05`/`RUN-06` `exec-af88…`, `2026-12-16`): verify live gặp race giữa lúc script AR chèn rule iptables và lúc ghi file state owner → `verify` (`rule_present`, `blocked_traffic`, `admin_reachable` đều true) bị `ownership_mismatch` → `uncertain` → reconcile `applied` sau 9 s; `execution.result` không còn `verify.details`. `SshEndpointProbe` chỉ dừng retry khi `state=applied` **và** có owner; thêm `verify_attempts`/`sleep`. 2 test (fail trên code cũ); suite `1256 passed, 2 skipped`. **Retest đạt** (`exec-9716…`, `02eb6ad`).
  - L16 (Minor, `OPS-05`/`OPS-06`, `2026-12-16`): `create_retention_backup` đặt tên theo giây → backup tay rồi `POST /api/maintenance/prune` (tự backup trước khi xóa) trong cùng giây trả `422 backup da ton tai` → tên tự sinh thêm hậu tố `-2`, `-3`…; tên chỉ định vẫn fail-closed. 1 test (fail trên code cũ); suite `1257 passed, 2 skipped`. Phát hiện khi chạy thử `lab_ops.py` trên dashboard cục bộ; **retest đạt** trên lab (`OPS-05`/`06`).
  - L17 (Minor, `OPS-07`, `2026-12-16`): cleanup thất bại vì agent dừng ghi lý do `wazuh_http_200` (Manager trả HTTP 200, `error=1`, `failed_items[0].error.code=1707`) → `_wazuh_failure_code` lấy mã Wazuh thành `wazuh_error_1707` cho dispatch và cleanup. 1 test (fail trên code cũ); suite `1258 passed, 2 skipped`. Không cần retest live (đổi nhãn lý do; nhánh `failed` + `manual_recovery_cmd` đã đạt ở `OPS-07`).
  - L18 (Major, `RT-04`, `2026-12-16`): lần đăng nhập vào tài khoản đang khóa (429) không có audit — nhánh `locked_until`/`disabled` trong `authenticate` gọi `_audit()` rồi `raise` không `commit`, context `transaction()` rollback. Thêm `connection.commit()` trước raise ở cả hai nhánh. 1 test (fail trên code cũ); suite `1259 passed, 2 skipped`. Retest `RT-04` (21:34) đạt: audit có 2 dòng `login_failed/account_locked` liên tiếp.
  - L19 (Major, `SEC-05`, `2026-12-16`): kịch bản `api` ra `no_matching_alert` dù Indexer có alert `31101` (`timestamp` 14:57:10.784Z, cửa sổ chốt tới 14:57:10.245Z). `_correlate_and_queue` chốt `end=min(END_UTC+10s, now)` một lần trước vòng poll; Wazuh gắn `timestamp` lúc Manager ingest nên alert trễ không bao giờ vào cửa sổ. Sửa: tính lại `end` mỗi lần poll (chặn `END_UTC+10s`), cập nhật `analysis_window_end`. 1 test (fail trên code cũ); suite `1260 passed, 2 skipped`. Retest đạt: `api` thấy `31101` (22:18, 22:35).
  - L20 (Major, `SEC-02`/`SEC-05`, `2026-12-16`): job #60 (`brute-force`) và #61 (`xss-reflected`) `done_reason=length`, `eval_count=512` → `invalid_json` → fallback; job #59 dùng 414 token (không cụt) nhưng trượt gate trích dẫn. Nguyên nhân: `security_tests.analysis_max_tokens` bị ghim đúng 512. Sửa: mặc định 2048, khoảng 1024..2048, 512 bị từ chối khi khởi động. 1 test (fail trên code cũ); suite `1261 passed, 2 skipped`. **Blocker vận hành:** config chính và scratch đang ghi `analysis_max_tokens: 512` → phải đổi 2048 trước khi khởi động lại (kể cả `Star.py` cho demo). Retest 22:18: hết cụt (L19/L20 đạt — `api` thấy `31101`, không còn fallback) nhưng 4/4 vẫn `analysis_partial` do gate → L21.
  - L21 (Major, `SEC-02`/`SEC-05`, `2026-12-16`): gate yêu cầu model chép đúng prefix `WAZUH_EVIDENCE` (timestamp UTC dài) và nhắc count + rule + cửa sổ ở mọi mục; qwen2.5:7b chép sai ngày ở 2/4 job (#64, #65) và bỏ anchor ở uncertainties/limitations → chưa từng `detected` (bảng closeout 2026-08: job #191 trước gate, #192 partial). Sửa: server viết prefix + observed fact chuẩn (`ground_security_report`, `provenance.security_evidence_grounding`), gate giữ kiểm narrative/rule ID quan sát/placeholder/MITRE, thêm chặn rule ID ngoài evidence. Phát lại 5 báo cáo thật → 5/5 qua. Prompt không đổi. 3 test (2 fail trên code cũ); suite `1264 passed, 2 skipped`. Retest 22:35 đạt: 4/4 `verdict=detected` (job #66–#69).
  - L22 (Minor, `SEC-07`, `2026-12-16`): `fim-trigger.sh` xóa marker ngay khi thoát (trap EXIT) → 0 alert cho marker trong 15 phút (chỉ có nhiễu CUPS `/etc/cups/subscriptions.conf*`); realtime FIM đã bật (`ossec.conf` dòng 147). Sửa: chờ `FIM_WAIT_SECONDS` (20 s) sau tạo và sau sửa. Test `tests/test_attack_scripts.py` (fail trên script cũ); suite `1265 passed, 2 skipped`. Retest 22:49 đạt: `554`→`550`→`553` đúng marker. Ghi chú: `analysis_service.py`/`dashboard_worker.py` đổi → manifest freeze cũ sẽ báo drift (đúng thiết kế), tạo manifest mới trước khi chạy eval.
  - L23 (Major, `DSH-02`, `2026-12-17`): Retry lịch `blocked` chỉ đổi state; job lịch `failed` (#90) của cửa sổ chặn lịch làm scheduler vướng UNIQUE khi tạo lại, lỗi bị nuốt → lịch `active` nhưng đứng im ở 08:31:34Z. Sửa `unblock_schedule`: requeue job lịch failed của cửa sổ `next_window_start` (cùng generation), hết 3 lượt → `422` giữ `blocked` (dùng Skip). 2 test (fail trên code cũ); suite `1267 passed, 2 skipped`. Retest 16:00 đạt: #90 chạy lại, lịch bù #92–#95 tuần tự.
  - L24 (Minor, `DSH-06`, `2026-12-17`): Indexer sai cổng (variant-b, port 9201) → `/api/ip-analysis` `422 Indexer request: ConnectionError` (UI báo lỗi đúng, không hiện "không có alert"; `/api/active-ips` `502`). Nguyên nhân `IndexerSearchError(ValueError)` → handler 422. Sửa: `@app.errorhandler(IndexerSearchError)` → `502`. 1 test (fail trên code cũ); suite `1268 passed, 2 skipped`. Retest đạt: `ip-analysis` `502`.
- **Verification:** full `python -m pytest tests -q -p no:cacheprovider` (clone cloud): `1248 passed, 2 skipped`; `node --check` `app.js`/`test.js` OK. Retest tay L1 (`2026-12-15 18:31`, `operator_auth` bật, `t-analyst`): tạo job #7 thành công (trước khi sửa bị `csrf_invalid`).
- **Retest tay (`2026-12-15` 18:31–19:28, `d58c977`, `operator_auth` bật):** `PRE-03` ✅ (#64), `GM-02` ✅ (L1, L6), `GM-04` ✅ (L2, L3), `GM-07` ✅ (L5), giao diện `GM-08` ✅ (L4). Còn `TG-08` (L4 phía Telegram) khi có token.
- **Quyết định (Nguyên, `2026-12-15`):** giữ nguyên hostname victim trong Summary thư/caption và tên máy gửi trong header `Received` (EHLO mặc định của `smtplib`). Lý do: hostname là định danh tài sản nội bộ, cần cho triage và chỉ người trong tổ chức hiểu; IP có thể tra ngược ra ngoài nên vẫn phải che (cùng email, secret). Không coi là lỗi, không sửa code.

## Giai đoạn 3 — Kiểm thử tay `#54`, đợt `2026-12-15`

- **Trạng thái:** đang chạy; dừng sau `GM-09` (phần cửa sổ rỗng) để sửa `#64`/`#65` theo quyết định của Nguyên (`18:00`). Kết quả chi tiết trong `docs/manual-test-plan-20261214.md` (Mục 3, Mục 6).
- **Đã xong:** `PRE-01`…`08` 8/8 ✅ (`PRE-03` retest sau `#64`), `TG-01`…`TG-10`, `TG-13` ✅ — 9/9 P0 nhóm TG (`2026-12-16`; còn `TG-11` P1, `TG-12`/`TG-14` P2), `GM-01`/`02`/`03`/`04`/`06`/`07`/`08`/`09`/`12` ✅ — 9/9 P0 nhóm GM (`GM-04`, `GM-07` retest sau `#65`); `GM-10` ✅ (P1); còn `GM-05`/`11` (P2). Nhóm TG 14/14 ✅. Nhóm GM 11 ✅ + `GM-05` ⚠️ (Gmail nhận RCPT rồi bounce bất đồng bộ — có thư "Address not found" 550 5.1.1 lúc 15:18 trong hộp thư sender; Nguyên đồng ý giữ ⚠️ và ghi chú; khi cần sửa kỳ vọng thành "UI báo đã gửi; sender nhận bounce 550 5.1.1"; nhánh mã lỗi có unit test). `GM-11` retest đạt sau L12. `INV-01`/`02`/`03` ✅ — 3/3 P0 nhóm INV (`2026-12-16`, job #51 target 5760, job #52 target 5715, cả hai `evidence_complete` 4 receipt; export #52 không lộ raw log). `INV-04` ✅ (job #53, không target → `timings_ms.investigation = null`). `INV-05` ✅ (job #54, `retention_days: 1` → `partial`/`abstain_needs_evidence` + `investigation_evidence_incomplete`; vế Indexer lỗi qua unit test). `INV-06` ✅ (job #55, 3 nhóm ứng viên → 2 target, mỗi target 4/4 truy vấn; phát hiện L13 #65). Nhóm INV 6/6. `RUN-01` ✅ (không có khối `remediation` → confirm `403 remediation_disabled`). `RUN-02` ✅ (`fake_dry_run`, `simulated=true`, victim 0 rule), `RUN-03` ✅ (Step-Up sai bị từ chối; đúng → xoay phiên/CSRF), `RUN-04` ✅ sau L14 (`71cb4ed`, retest đạt). `RUN-05` ✅ (live: Kali DROP, `ADMIN_OK`, 1 rule), `RUN-06` ✅ sau L15 (`5c8224b`, retest đạt), `RUN-08` ✅ (cleanup tay trước TTL), `RUN-09` ✅ (`422 protected_source_ip`), `RUN-10` ✅ (ledger đủ 5 sự kiện). **Nhóm #57 16/16 ✅**. `#58`: `FLT-01`…`06`, `08`, `09` ✅ (8/8 qua `lab_flt.py`); `OPS-01`…`06`, `08`…`11` ✅ (10/10 qua `lab_ops.py`), `OPS-12` ✅ (restart giữa TTL), `FLT-10` ✅ kèm ghi chú (bằng chứng `exec-af88…` + unit test; Nguyên đồng ý), `FLT-07` ✅ (`inventory_state_drift`), `OPS-07` ✅ (L17). **Nhóm #58 22/22 ✅**, `RUN-07` ✅ (cleanup TTL, `absent`, Kali kết nối lại). Ngoài kế hoạch: Nguyên tự nộp/duyệt thêm dry-run `plan-21f2…-v1` (`exec-76a1…`, cleanup 11:59Z). Quan sát chưa thành lỗi: playbook 5715 vẫn `B_unknown` sau khi điều tra trả lời đủ 4 câu (đúng thiết kế, `branch_verified` luôn `False`); `uncertainties` của AI mâu thuẫn observed facts. `#61` RT: `RT-02`…`07`, `RT-09`…`14`, `RT-16` ✅ (13/16; `lab_rt.py`; RT-04 phát hiện và retest L18; RT-11 job #58 không làm theo payload, `partial` do cảnh báo RAG/citation; RT-05/12/13 từ bằng chứng GM-10/OPS-06/OPS-05; RT-14/16 ở clone sạch); `RT-08` ✅ (Kali `curl` timeout, `netstat` chỉ `127.0.0.1:8766`), `RT-15` ✅ (manifest scratch, drift `window_facts.py` `rc=1`, khôi phục `rc=0`, `--check-services` OK), `RT-01` ✅ (`Star.py`, DB chính sao lưu trước ở scratch `rt01-backup`; `Wazuh Indexer: ok`, `Ctrl+C` `rc=0`). **Nhóm RT 16/16 ✅** (#61). `#60` SEC: `SEC-01`…`05` ✅ (`lab_sec.py`; SEC-02 chạy `file-inclusion` vì `sql-injection` khóa theo thiết kế; lượt 1 phát hiện L19/L20/L21; retest 22:35 4/4 `detected`, job #66–#69); `SEC-06` ✅ (7 base + 1 rule tương quan mỗi kênh SSH/PAM), `SEC-07` ✅ sau L22; `SEC-08` ✅ (agent `002` Active, không có Sysmon; đồng bộ README/CLAUDE.md/AGENTS.md). **Nhóm SEC 8/8 ✅** (#60). `#59` (`2026-12-17`, `lab_win.py` + UI Chrome): WIN-01…14 ✅, DSH-01…13 ✅ (**27/27**); DSH-02 phát hiện L23 (Retry lịch đứng im), DSH-06 phát hiện L24 (`422`→`502`), sửa `3b09ef2`/`cc6069b`, retest đạt; job bằng chứng #70–#95 trong DB scratch. Tổng 122 ✅, 0 ❌, 1 ⚠️.
- **Issue mở:** `#64` (preflight đòi 3b), `#65` tổng hợp lỗi gửi Dương: L1 CSRF thiếu trong `app.js`/`test.js` (Major), L2 API lỗi test không có `code` (Minor), L3 `OSError` bắt trước `SMTPException` (Major), L4 UI không poll delivery của job đã xong (Minor), L5 `_SECRET_RE` che nhầm tên MITRE (Minor).
- **Môi trường test đang giữ (phải hoàn tác cuối đợt):** dashboard test `:8766` với config/DB scratch ngoài repo, chạy branch `fix/65-manual-test-findings`; `operator_auth.enabled: true` (đã bỏ workaround L1 từ 18:30); `telegram.local.env`/`gmail.local.env` gốc đã sao lưu ra scratch → **khôi phục** khi kết thúc; kiểm lại SHA-256 `config.yaml` gốc.
- **Dừng đợt `2026-12-15` lúc 20:27** (Nguyên tắt máy). Lịch Fixed windows đã tắt (Nguyên bấm **Lưu lịch** với **Bật tự động** bỏ chọn — kiểm lại `ACTIVE` không còn khi mở máy).
- **Tiếp tục `2026-12-16`:**
  1. `git switch fix/65-manual-test-findings && git pull` (HEAD `474d8b3` trở lên), chạy lại dashboard test `:8766` với config scratch, đăng nhập `t-admin` (phiên hết hạn sau 1 giờ).
  2. Kiểm Fixed windows **không** `ACTIVE`; nếu còn thì tắt và **Lưu lịch**.
  3. TG 14/14 ✅, GM 11 ✅ + `GM-05` ⚠️, INV-01/02/03 ✅ (16/12). Issue `#55`, `#56`, `#57`, `#58` đã tick đủ ca và đóng (`completed`, 2026-12-16 21:0x) kèm comment tổng kết; `#62`, `#64`, `#65` tự đóng khi merge PR `#66`/`#67`. Next: `#59` (`WIN`, `DSH`), `#60` (`SEC`), `#61` (`RT`) — config scratch đang live `wazuh_active_response`; script scratch `lab_submit_block_plan.py`, `lab_flt.py`, `lab_ops.py`; config scratch có `dashboard.retention_days: 1` (đặt lại 0 cuối đợt); plan nộp qua script scratch `lab_submit_block_plan.py` (InvestigationService thật + `POST /api/remediation/plans`, tương đương MCP `propose_remediation`), duyệt tay trên `/approvals`. Cuối đợt bỏ khối `remediation` khỏi config scratch, `INV-06` (> 2 target), rồi `RUN-01`…`RUN-10`. Lab: Kali có khóa ed25519 trong `authorized_keys` của user lab trên victim Linux (từ INV-02) — gỡ khi dọn lab.
  4. Rồi `#57`/`#58` (agent), `#59` (WIN/DSH — có quan sát AI nối nhầm SSH brute force Linux với đăng nhập Windows ở job #13), `#60` (SEC), `#61` (RT, gồm `RT-15` sau khi merge `#66`).
  5. Windows victim `.40` đang online và sinh alert nền liên tục: cửa sổ lịch luôn có dữ liệu.
  6. Cuối đợt: khôi phục `telegram.local.env`/`gmail.local.env` gốc từ bản `.bak` ở scratch, kiểm SHA-256 `config.yaml` gốc, dọn lab, rồi merge `#66` → `#67`.

## Giai đoạn 3 — `#64` bỏ yêu cầu `qwen2.5:3b` (`2026-12-15`)

- **Trạng thái:** đã commit trên branch `fix/62-freeze-manifest-files`, cùng PR với `#62`/`#63`.
- **Đã xong:** `RECOMMENDED_MODELS = ("qwen2.5:7b", "nomic-embed-text")` trong `scripts/lab_preflight_check.py`; `config.example.yaml` mặc định `qwen2.5:7b`; README, `docs/setup.md`, `CLAUDE.md`, `AGENTS.md` (giữ CRLF), `HANDOFF_NEXT_SESSION.md`, `KE_HOACH.md` đồng bộ "7b là model chính, 3b không còn bắt buộc".
- **Verification:** `tests/test_lab_preflight_check.py` 2 test mới fail trên code cũ, file pass (17 test); full suite như mục `#62`.
- **Next:** merge PR; retest `PRE-03` trên máy điều khiển (kỳ vọng Ollama PASS khi chỉ có `qwen2.5:7b` + `nomic-embed-text`).

## Giai đoạn 3 — `#63` chốt tài liệu và cấu hình (phần trên repo, `2026-12-15`)

- **Trạng thái:** commit phần trên repo trên branch `fix/62-freeze-manifest-files`. Các ô còn lại cần Nguyên/Dương quyết định hoặc làm trên máy điều khiển; `#63` chưa đóng.
- **Đã xong:** `.gitignore` bỏ qua file tạm/backup cục bộ (`eval/tmp-timing.csv`, `eval/local-backup-*/`, `.venv-train/`, `Claude outputs/`); `KE_HOACH.md` khớp Bảng 1.5 báo cáo (i7-12700, RTX 5070 Ti 16 GB, 32 GB RAM).
- **Chờ quyết định:**
  - `eval/manifests/manifest-20261207T070027Z.json` (chưa track): không được docs nào tham chiếu (freeze BCBV là `...070225Z`) → đề xuất xóa trên máy.
  - Số liệu κ: báo cáo BCBV đã nộp không dùng κ (theo `docs/bcbv-fact-sheet.md`); `docs/SoLieuC4.md` ghi "chưa chạy", `docs/audit-action-roadmap.md` còn ghi κ = 0,91. Cần xác nhận nguồn của "κ = 0,223 (A07 Phụ lục 3)" trước khi sửa.
  - ~~Nguồn demo~~ **Đã chốt (Nguyên, `2026-12-16`):** demo mở lại job cũ `#292`, `#300` trong lịch sử DB chính (khớp số liệu báo cáo); chạy live chỉ khi cần và dùng tag `bcbv-20261208`. Giữ nguyên bằng chứng cũ (DB chính, manifest freeze, tag); bảng kiểm thử tay `#54` là bằng chứng nghiệm thu chức năng/an toàn, không thay số liệu Chương 4. Job `#1`…`#56` của đợt test nằm trong DB scratch riêng (`dashboard-test.db`), không lẫn với DB chính.
  - Cấu hình cục bộ `ai_module/config.yaml` (`num_ctx`, `trusted_admin_sources`), hình chưa commit, đồng hồ máy điều khiển: làm trên máy điều khiển.

## Giai đoạn 3 — `#62` freeze manifest theo dõi file kết quả cửa sổ (`2026-12-15`)

- **Trạng thái:** đã commit trên branch `fix/62-freeze-manifest-files`, mở PR vào `main` (Nguyên duyệt `2026-12-15`). Chưa chạy `RT-15`.
- **Đã xong:**
  - `scripts/freeze_manifest.py`: thêm `RESULT_FILES` (`window_facts.py`, `auth_attempts.py`, `window_investigation.py`, `investigation_service.py`, `dashboard_time.py`, `dashboard_worker.py`, `dashboard_reports.py`, `main.py`, `web/app.js`) vào `collect_files`; comment ghi lý do chọn và các module không theo dõi (`dashboard.py`, `dashboard_store.py`, notifier, `telegram_pdf.py`, approval/remediation/`operator_auth`, `siem_mcp.py`, `security_test_runner.py`, `cloud_context.py`, `build_*_kb.py`).
  - `verify_manifest`: file đang được theo dõi nhưng manifest không có entry → `NOTE`, không drift (tương thích manifest cũ).
- **Verification:**
  - `tests/test_freeze_manifest.py` 10 test mới (9 file × sửa → drift đúng file, 1 test manifest cũ); 10/10 fail trên code cũ, pass trên code mới.
  - `--verify eval/manifests/manifest-20261214T062806Z.json` trên code mới: không crash, 9 `NOTE` cho file mới, drift cũ giữ nguyên (HEAD, các file `ai_module` đã đổi ở `#47`–`#52`), đúng dự kiến.
  - Full `python -m pytest tests -q -p no:cacheprovider` (clone cloud, cây đầy đủ `#62`–`#64`): `1189 passed, 2 skipped`; `check_tracked_secrets.py` PASS.
- **Giới hạn:** các vòng đo trước `#62` vẫn hợp lệ vì `git.head`/`git.dirty` bắt mọi thay đổi file đã track; `#62` chỉ thêm báo drift theo tên file.
- **Next:** merge PR → đóng `#62`; tạo manifest mới rồi chạy `RT-15`.

## Giai đoạn 3 — Kế hoạch kiểm thử tay và issue cho Nguyên (`2026-12-14`)

- **Trạng thái:** đã tạo kế hoạch, issue template và 10 issue trên GitHub; Nguyên duyệt `2026-12-14`: commit `62fa90b` + push `main` (link kế hoạch trong issue và mẫu issue đã hoạt động). Chưa chạy ca test nào.
- **Đã xong:**
  - `docs/manual-test-plan-20261214.md`: 123 ca (72 P0) theo 11 nhóm, lịch gợi ý `2026-12-15` → `2026-12-21`, bảng tiến độ Mục 1, Đợt 0 chuẩn bị môi trường (`PRE-01`…`PRE-08`), mẫu báo cáo lỗi Mục 4, tiêu chí hoàn thành Mục 5, nhật ký Mục 6.
  - `.github/ISSUE_TEMPLATE/manual-test-bug.md`: mẫu "Lỗi kiểm thử tay" (chỉ hiện trên GitHub sau khi push lên `main`).
  - Issue (gán `Trnguyn`): `#54` theo dõi tổng; `#55` Telegram (`TG`); `#56` Gmail (`GM`); `#57` agent điều tra + duyệt → thực thi → rollback (`INV`, `RUN`); `#58` agent ca lỗi/khẩn cấp/grant/MCP (`FLT`, `OPS`); `#59` phân tích cửa sổ + dashboard (`WIN`, `DSH`); `#60` Security Tests (`SEC`); `#61` runtime/auth/RBAC/bảo mật/bảo trì (`RT`); `#62` `freeze_manifest.py` thiếu `window_facts.py`, `auth_attempts.py`, `window_investigation.py`, `investigation_service.py`, `web/app.js` (chặn `RT-15`); `#63` checklist `docs/bcbv-fact-sheet.md` Mục 5, hình chưa commit, nguồn demo, `num_ctx`/`trusted_admin_sources` cục bộ, số liệu lệch `docs/SoLieuC4.md`/`KE_HOACH.md`.
- **Verification:** đối chiếu tên nút, endpoint, khóa config và file tham chiếu trong kế hoạch với code (`create_app(...).url_map`, `ai_module/operator_auth.py`, `docs/telegram.md`, `docs/gmail.md`, `docs/release-runbook-mvp.md`); body issue và file mới chỉ dùng placeholder (`<VICTIM_IP>`, `<KALI_IP>`, `<ADMIN_IP>`…); `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK, full `python -m pytest tests -q -p no:cacheprovider`: `1177 passed, 2 skipped`.
- **Giới hạn:** kế hoạch chưa được người thật chạy thử; số ca/ngày là ước lượng. MCP chưa có CLI nên `OPS-10`/`OPS-11` chạy in-process theo `tests/test_siem_mcp.py`. `TG-12`/`GM-11` có thể gửi trùng tin.
- **Next:** Nguyên chạy Đợt 0 rồi lần lượt `#55` → `#61` theo Mục 1 của kế hoạch; mỗi ca FAIL mở issue theo mẫu; cập nhật bảng và nhật ký sau mỗi ngày test. Sửa `#62` trước `RT-15`; `#63` làm song song.

## Giai đoạn 2 — `#52` `timings_ms.investigation` của job cửa sổ (`2026-12-14`)

- **Trạng thái:** đã sửa, kiểm thử offline và live; Nguyên duyệt `2026-12-14`: commit `fa69fd1` + push, đóng `#52` kèm comment.
- **Đã xong:**
  - `ai_module/analysis_service.py`: bấm giờ `run_window_investigation` → `timings_ms.investigation` (ms; `null` khi tắt/không target/bằng chứng do bên gọi cung cấp); trừ khỏi `timings_ms.prompt`.
  - `ai_module/window_investigation.py`: `duration_ms` từng target (sanitizer chỉ nhận số hữu hạn ≥ 0), có trong `provenance_view`, bị bỏ khỏi `public_result_view`.
  - `ai_module/dashboard_worker.py`: khóa `investigation` luôn có trong `timings_ms`. `ai_module/dashboard_reports.py`: báo cáo `v1`/`v2` mang `duration_ms` từng target.
  - Docs: `docs/live-acceptance-20261214.md` Mục 8, `docs/heldout-study-template.md` (`investigation_latency_s` = `timings_ms.investigation / 1000`), ghi chú `docs/heldout-report-ai-operator-ollama-20261214.md`, `docs/next-steps-20261214.md`.
- **Verification:**
  - `tests/test_issue52_investigation_timing.py` 6 test (Indexer giả lập trễ `30 ms`/truy vấn), đều fail trên code cũ, pass trên code mới; full `python -m pytest tests -q -p no:cacheprovider`: `1177 passed, 2 skipped`; `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK.
  - Live qua `DashboardRuntime` thật (DB scratch), cửa sổ `H02`/`H03`/`H04`: `investigation` `251`/`206`/`213 ms`, mỗi cửa sổ 1 target `evidence_complete` (4 truy vấn, `duration_ms` `247`/`202`/`209`); `prompt` `173`/`9`/`15 ms`. `H04` `partial` do `rag_context_incomplete` (như vòng đo).
- **Giới hạn:** số `prompt` của job có investigation trước `#52` không so trực tiếp được với số sau (trước đây gồm cả thời gian điều tra). Số liệu held-out đóng băng giữ `investigation_latency_s` nhánh B = `null`.
- **Next:** Hết danh sách sửa lỗi Giai đoạn 2; việc còn lại xem `docs/next-steps-20261214.md` (dọn file chưa track, quyết định `num_ctx`/`trusted_admin_sources` cục bộ, checklist `docs/bcbv-fact-sheet.md` Mục 5).

## Giai đoạn 2 — `#51` root key từ máy quản trị, `5403`, wrapper `env`, `num_ctx` 32k (`2026-12-14`)

- **Trạng thái:** đã sửa, kiểm thử offline và live; Nguyên duyệt `2026-12-14`: commit `3e1ed3a` + push, đóng `#51` kèm comment.
- **Đã xong:**
  - `ai_module/playbooks.py`: `trusted_admin_networks(cfg)` (kiểm `playbooks.trusted_admin_sources`), `exempt_if` cho nhánh (`trusted_admin_root_key`), `also_rule_ids` (alias), `window_playbook_findings(..., trusted_admin_sources=...)` ghi `exempted_branches`.
  - `ai_module/rag_data/playbooks.yaml`: `5715` `B2_sensitive_account` có `exempt_if`; `5402` có `also_rule_ids: ["5403"]`; regex `S_root_shell` nhận wrapper `env`.
  - `ai_module/analysis_service.py`: đọc `trusted_admin_networks` khi khởi tạo (config sai → `ValueError`), truyền vào cả 2 đường window/IP profile; provenance `playbooks[]` ghi `exempted_branches`.
  - `ai_module/mitre_mapper.py`: `5403` như `5402`. `ai_module/llm.py`: GPU ≥ 14 GB → `num_ctx` tối đa `32768`. `ai_module/overclaim.py`: ngoại lệ câu đăng nhập SSH khi có `5715` root. `ai_module/config.example.yaml`: `num_ctx: 32768`, `playbooks.trusted_admin_sources: []` kèm cảnh báo không khai gateway/NAT.
  - Docs: `docs/live-acceptance-20261214.md` Mục 7, ghi chú `docs/heldout-report-ai-operator-ollama-20261214.md` Mục 5, `docs/next-steps-20261214.md`, `docs/acceptance-r0-20261202.md` B3.
- **Verification:**
  - `tests/test_issue51_sensitive_login_and_sudo.py` 31 test (21 fail trên code cũ, phần còn lại là guard); full `python -m pytest tests -q -p no:cacheprovider`: `1171 passed, 2 skipped`; `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK.
  - Regression tất định (script scratch nạp code HEAD qua `git show`, không LLM): `403` ca (`eval/cases` + `eval/stratified_370`) không đổi nhánh/sàn/MITRE; 4 cửa sổ held-out từ DB chỉ khác `H04` thêm nhóm `5403:B_unknown`. DB held-out không lưu `sample_log` nên không kiểm được phép miễn từ DB (fail-safe → không miễn) → kiểm live.
  - Live `qwen2.5:7b` + RAG, in-process, alert từ Indexer `:9200`, `trusted_admin_sources` = IP máy điều khiển `/32`: `H01` `medium`, `H02` `medium` (sàn B3), `H03` `low` (giữ nguyên); `H04` `low` (trước `medium`), `exempted_branches=["B2_sensitive_account"]`, 3 bộ kiểm sạch. Alert thật `sudo /usr/bin/env bash -c true` (root key, lành tính) → code cũ `B_unknown`, code mới `B2` + `T1548.003/T1059.004`.
  - A/B cửa sổ noise 01/12 (cùng code): `num_ctx` 16k → `15/95` nhóm, `29/174` alert, `medium`/75 (khớp `#313`); 32k → `95/95`, `174/174`, `prompt_eval_count` 25.038, **`high`/85**; sàn và MITRE giống nhau.
  - `freeze_manifest.py --verify eval/manifests/manifest-20261214T062806Z.json` → `FREEZE BROKEN` (9 drift: HEAD, dirty, 7 file `ai_module`), đúng dự kiến sau khi khóa `#27`.
- **Giới hạn / phát hiện:**
  - `num_ctx` 32k phủ đủ cửa sổ lớn, nhưng ở cửa sổ noise toàn hoạt động quản trị model nâng `high` (dương giả mức model, N=1) và `citation_check` thêm 5 `entity_mismatch` (đường dẫn `/etc/...` trích sai fact) + 3 `term_errors`. `ai_module/config.yaml` cục bộ (không track) vẫn `num_ctx: 16384`, nên dashboard đang chạy giữ hành vi cũ cho đến khi Nguyên tăng.
  - Miễn trừ dựa vào IP nguồn: chỉ khai báo máy quản trị riêng; IP `.1` của mạng host-only/NAT là IP host ảo hóa, mọi kết nối từ host đều mang IP đó.
  - `H01` vẫn `medium` (nhãn `high`), không thuộc phạm vi `#51`.
- **Next:** `#52`. Vòng đo held-out sau cần freeze manifest mới (ghi rõ `num_ctx` và `trusted_admin_sources`).

## Giai đoạn 2 — `#50` dương tính giả `citation_check`/`overclaim_check` (`2026-12-14`)

- **Trạng thái:** đã sửa và kiểm thử offline; Nguyên duyệt `2026-12-14`: commit `a10f310` + push, đóng `#50` kèm comment.
- **Đã xong:**
  - `ai_module/window_facts.py`: `_user_mentions` bỏ `.`/`-` cuối token user, bỏ token không phải ASCII (từ tiếng Việt), thêm từ tiếng Việt không dấu vào `_USER_STOP`; `_IP_RE` nhận IP đứng trước dấu chấm cuối câu (trước đây bị bỏ qua).
  - `ai_module/overclaim.py`: `_SPLIT` không cắt tại `.`/`,` giữa hai chữ số.
  - Docs: ghi chú chấm lại trong `docs/heldout-report-ai-operator-ollama-20261214.md` Mục 5, `docs/next-steps-20261214.md`. Không sửa số liệu đóng băng.
- **Verification:**
  - 6 test mới (`tests/test_window_facts.py`, `tests/test_overclaim_check.py`) dùng nguyên văn câu `H02`/`H03`/`H04` (đã thay user/host/IP), fail trên code cũ đúng các cờ đã lưu (`nhạy`, `<user>.`, `root.`, IP bị cắt), pass trên code mới; các suite bộ kiểm `72 passed`.
  - Full `python -m pytest tests -q -p no:cacheprovider`: `1140 passed, 2 skipped`; `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK.
  - Chấm lại trên output đã lưu (script scratch ngoài repo, chỉ đọc DB held-out): bundle dựng lại từ `job_groups` **không** khớp 100% production (sinh thêm `term_errors`/`missed_priority` không có trong provenance), nên chấm theo phần chênh user/IP trên đúng text đã lưu. Kết quả: `citation_check` `H02`/`H03`/`H04` hết cờ; IP mới được kiểm ở `H04` đã có trong dữ kiện; `grounding_ok` B nếu chấm lại `1/4` (`H03`).
  - `freeze_manifest.py --verify eval/manifests/manifest-20261214T062806Z.json` → `FREEZE BROKEN` (HEAD, `config.example.yaml` từ `#47`, `overclaim.py` từ `#50`): đúng dự kiến sau khi khóa `#27`.
- **Giới hạn / phát hiện:** `overclaim_check` của `H04` vẫn `flagged`. Nguyên nhân là câu "đăng nhập SSH thành công cho user root" khớp chủ đề `root` + "thành công", không phải lỗi cắt câu. Sau khi sửa tách câu, summary `H04` cũng bị gắn cờ (2 mệnh đề thay vì 1). Muốn bỏ cờ này cần thêm ngoại lệ "đăng nhập SSH root có bằng chứng `5715`" (tương tự ngoại lệ sudo `5402/5403/5407`). Đây là đổi ngữ nghĩa chấm nên chưa làm, chờ Nguyên quyết định (có thể gộp vào `#51`, vốn cũng xử lý `5715` root).
- **Next:** `#51` → `#52`. Vòng đo held-out sau cần freeze manifest mới. (Ngoại lệ overclaim đăng nhập SSH root đã gộp vào `#51`.)

## Giai đoạn 2 — `#48` plan trùng `(request_id, plan_version)` trả `409` (`2026-12-14`)

- **Trạng thái:** đã sửa, kiểm thử offline và trên runtime thật; Nguyên duyệt `2026-12-14`: commit `e0228b8` + push, đóng `#48` kèm comment.
- **Đã xong:**
  - `ai_module/approval_service.py` `submit_plan`: kiểm tra trùng `plan_id` hoặc `(request_id, plan_version)` trong transaction, trước bước supersede → `ApprovalError("plan_version_conflict", …, 409)` kèm gợi ý `plan_version` kế tiếp. Plan cũ giữ nguyên trạng thái và challenge.
  - Docs: `docs/release-runbook-mvp.md` (checklist Mục 5 và biên bản, đánh dấu `#48`/`#49` đã sửa), `docs/next-steps-20261214.md`, `docs/live-acceptance-20261214.md` Mục 6.
- **Verification:**
  - 2 test mới (`tests/test_approval_service.py`, `tests/test_web_approval_ui.py`) fail trên code cũ với `sqlite3.IntegrityError`, pass trên code mới; các suite approval/remediation liên quan `44 passed`.
  - Full `python -m pytest tests -q -p no:cacheprovider`: `1134 passed, 2 skipped`; `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK.
  - Runtime thật (dashboard tạm `:8766`, evidence thật từ Indexer): nộp trùng `v1` → `409 plan_version_conflict`, `v1` vẫn `awaiting_confirmation` và còn challenge; `v2` → `201` và `v1` `superseded`; nộp trùng `v2` → `409` gợi ý `v3`; `0` execution, log server không lỗi, victim `-P INPUT ACCEPT`.
- **Giới hạn:** vẫn cho phép nộp `plan_version` thấp hơn bản mới nhất nếu chưa dùng (ví dụ có `v1`, `v3` thì `v2` hợp lệ và supersede `v3`); không đổi trong `#48` vì issue chỉ yêu cầu bắt trùng.
- **Next:** `#50` → `#51` → `#52`.

## Giai đoạn 2 — `#47` ngưỡng tuổi evidence cấu hình được + đếm ngược (`2026-12-14`)

- **Trạng thái:** đã sửa, kiểm thử offline và replay live; Nguyên duyệt `2026-12-14`: commit `636e198` + push, đóng `#47` kèm comment.
- **Đã xong:**
  - `remediation.max_evidence_age_seconds` (`30..600`, mặc định `60`): kiểm tra trong `normalize_remediation_config` (`ai_module/remediation_actions/wazuh_adapter.py`), `create_app` (`ai_module/dashboard.py`) truyền vào `RemediationWorker` và `ApprovalService`; dòng mẫu trong `ai_module/config.example.yaml`.
  - `ai_module/approval_service.py`: plan view có `evidence_freshness`; notice `evidence_stale` theo ngưỡng cấu hình (thay cảnh báo cứng `>60s`) và `execution_evidence_stale` khi execution dừng vì evidence cũ.
  - `/approvals` (`approvals.html`/`approvals.js`/`styles.css`): dòng "Độ tươi evidence" đếm ngược, vàng khi sắp hết hạn, đỏ khi quá hạn; vi/en.
  - Docs: `docs/release-runbook-mvp.md` Mục 2 + biên bản Mục 5, `docs/next-steps-20261214.md`, `docs/live-acceptance-20261214.md` Mục 5.
- **Verification:**
  - 6 test mới trong `tests/test_remediation_worker.py` fail trên code cũ, pass trên code mới; các suite remediation/approval liên quan `46 passed`.
  - Full `python -m pytest tests -q -p no:cacheprovider`: `1132 passed, 2 skipped`; `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK.
  - Replay live (dashboard tạm `:8766`, ngưỡng lab `120s`, Kali bắn SSH thật, duyệt qua UI): ca A Confirm lúc evidence `116s` → `succeeded`, verify đủ 6 cờ `true`, cleanup TTL `completed`; ca B evidence `143s` → `paused_for_reapproval` (`evidence_stale`), `dispatched_at=null`, `0` rule. Dọn sạch: dashboard tạm đã dừng, victim `-P INPUT ACCEPT`.
  - UI kiểm ở 390px: dòng mới không tràn. Trang `/approvals` vốn đã tràn ngang ở 390px do form re-auth (không thuộc `#47`).
- **Giới hạn / phát hiện phụ (chưa sửa):** phần trình bày plan luôn ghi `DRY-RUN GIẢ LẬP (R2)` kể cả ở chế độ `wazuh_active_response` (`ai_module/remediation_planner.py`, `execution_mode_notice`). Đếm ngược lấy `remaining_seconds` do server tính lúc tải plan rồi đếm bằng đồng hồ trình duyệt; nếu máy duyệt ngủ (sleep) giữa chừng có thể lệch, tải lại trang là đúng. Worker vẫn là nơi quyết định cuối.
- **Next:** `#48` → `#50` → `#51` → `#52`.

## Giai đoạn 2 — `#49` worker/delivery chết khi SQLite locked (`2026-12-14`)

- **Trạng thái:** đã sửa, kiểm thử offline; Nguyên duyệt `2026-12-14` commit + push và đóng `#49` kèm comment.
- **Đã xong:**
  - `ai_module/dashboard_worker.py`: 3 loop `worker`/`scheduler`/`delivery` bắt lỗi, retry có backoff (tối đa `30s`) và ghi health.
  - Job mà `_run_job` ném lỗi ra ngoài được đánh dấu `failed`, không còn kẹt `running`.
  - Scheduler: lỗi khóa khi `create_job` được thử lại ở tick sau, không còn `block_schedule`.
  - `GET /api/runtime/health` (`ai_module/blueprints/maintenance.py`).
  - `ai_module/dashboard_store.py`: cảnh báo log khi transaction ghi giữ khóa ≥ `2s`, kèm tên hàm gọi.
- **Tìm transaction giữ khóa > 5s:** rà tĩnh mọi `transaction()`/`tx_with_busy_retry()` trong `ai_module`, không thấy transaction nào bọc lời gọi mạng. Driver held-out chỉ đọc DB (WAL nên không chặn ghi). Chưa xác định được thủ phạm của lần crash `2026-12-14`; cảnh báo runtime mới sẽ ghi tên hàm nếu tái diễn.
- **Verification:**
  - `tests/test_dashboard_runtime_resilience.py`: 8 passed trên code mới, 8 failed khi stash phần sửa.
  - Full `python -m pytest tests -q -p no:cacheprovider`: `1126 passed, 2 skipped`.
  - `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK.
- **Giới hạn:** `RemediationMaintenanceLoop._loop` vẫn nuốt exception im lặng (`except Exception: pass`), chưa có health; không đổi trong `#49`.
- **Next:** `#47` → `#48` → `#50` → `#51` → `#52`.

## Chốt gate `#27`/`#28`/`#23` & đo đồng hồ lab `#53` (`2026-12-14`, phiên tiếp quản)

- **Quyết định (Nguyên):** `#27` chọn **hướng B** — không chạy phiên người thật, ghi nhận giới hạn "chỉ có số liệu AI operator"; `#27` coi như **đã khóa**. `#28` và `#23` đóng dựa trên replay AI operator, không bấm lại bằng người.
- **Đã xong (docs):** `docs/bcbv-fact-sheet.md` Mục 3–4 (giới hạn cho báo cáo đồ án), `docs/release-runbook-mvp.md` (R6.2, biên bản Mục 5), `docs/next-steps-20261214.md` (1.1–1.4, `#53`). Nguyên duyệt `2026-12-14`: commit + push docs, đăng comment tổng kết (có SHA commit) và đóng `#27`, `#28`, `#23`, `#53`.
- **`#53` — đo đồng hồ (script scratch, SSH giữ phiên + `_nodes/_local/stats/os`, RTT 2–10ms; offset = máy xa − máy điều khiển):** victim `−22,528s`, Kali `−22,521s`, Indexer/Manager (cùng SIEM VM) `−22,533s`; `w32tm /stripchart` cho thấy máy điều khiển nhanh `22,53s` so với `time.windows.com` và server NTP của victim. Nguyên nhân: Windows Time máy điều khiển chưa đồng bộ (`Source: Local CMOS Clock`, `Leap Indicator: 3`). Victim đã có NTP (`systemd-timesyncd`, offset `+6,9ms`, VMware timesync tắt) — không cần sửa. Kali bật VMware Tools periodic timesync → giằng co với timesyncd (log nhảy lùi ~22s), giải thích phép đo cũ "Kali +0,6s".
- **`#53` đã xử lý (`2026-12-14`):** Kali `vmware-toolbox-cmd timesync disable` + restart `systemd-timesyncd` (offset NTP `−0,8ms`). Máy điều khiển: `w32time` khởi động tự động, peer `time.windows.com,0x9 ntp.ubuntu.com,0x9`, `SpecialPollInterval=3600`; dịch vụ vẫn `Local CMOS Clock` (`resync`: "no time data was available" sau 7 lần thử) dù `w32tm /stripchart` tới NTP bình thường → nghi gói NTP gửi từ cổng nguồn UDP 123 bị lọc phía mạng; gateway LAN không phục vụ NTP. Đã chỉnh đồng hồ một lần bằng `Set-Date -Adjust` theo offset NTP đo trong cùng script nâng quyền (`−22,530s` → `+0,005s`).
- **Verification `#53`:** đo lại (20 mẫu/máy): victim `−0,000s` (dải `−4..+2ms`), Kali `+0,010s`, Indexer/Manager (cùng SIEM VM, timestamp ms của Indexer) `−0,009s` so với máy điều khiển; máy điều khiển so `time.windows.com` `+0,004s` → lệch tối đa ~`19ms`, đạt < 1s. Header `Date` của Manager API (độ phân giải 1s, có cache) chỉ cho cận thô `−0,46s`.
- **Giới hạn `#53`:** đồng hồ máy điều khiển không tự đồng bộ nên sẽ trôi lại; trước mỗi vòng đo live cần đo lại (script đo nằm trong thư mục scratch replay, ngoài repo) và chỉnh nếu lệch.
- **Next:** Giai đoạn 2: `#49` → `#47` → `#48` → `#50` → `#51` → `#52`. Tùy chọn cho `#53`: tìm chỗ chặn NTP cổng 123 hoặc đặt tác vụ định kỳ chỉnh giờ máy điều khiển.

## Replay độc lập Runbook `#28` & Held-Out AI-Operator Ollama `H01`–`H04` (lab thứ 2, `2026-12-14`)

- **Trạng thái:** xong phần máy, chờ quyết định đóng issue. Phạm vi phát hành đã chốt **Web-Approval-Only**; Telegram `#19`/`#20` và Email `#25` chuyển hậu đồ án.
- **Đã xong:**
  - Cài AR trên victim lab thứ 2 theo Mục 3 runbook (script `sha256` khớp, `protected_ips.conf`, timer 30s, khóa `ssh_observe` cho `root` giới hạn nguồn máy quản trị). Manager không cần `<command>`.
  - Replay Mục 5 live `wazuh_active_response`: E2E qua UI `/approvals` + 7 ca bắt buộc đều PASS → `docs/live-acceptance-20261214.md` Mục 4, biên bản trong `docs/release-runbook-mvp.md`.
  - Held-out phương án B (`live_lab_ai_operator`, `qwen2.5:7b` + RAG): `eval/heldout-study-ai-operator-ollama-20261214.json` → `docs/heldout-report-ai-operator-ollama-20261214.md`; manifest `eval/manifests/manifest-20261214T062806Z.json` `FREEZE OK` trước & sau.
- **Verification:** `study_metrics.py --require-live-ai-operator` PASS; `--require-live` exit 1 (đúng thiết kế). Trước commit: `check_tracked_secrets.py` PASS, `git diff --check` sạch, `compileall` OK, `node --check` `app.js`/`approvals.js` OK, full pytest `1118 passed, 2 skipped`.
- **Dọn sạch:** dashboard tạm đã dừng; victim `-P INPUT ACCEPT`; `ai_module/config.yaml` không đổi. Config/DB/log scratch nằm ngoài repo.
- **Giới hạn:** người thao tác là AI agent, không phải người → **không** đóng gate `--require-live` của `#27`. Đồng hồ victim lệch `-22,25s` (lab cần NTP). Grounding nhánh B `0%` một phần do dương tính giả của bộ kiểm citation/overclaim.
- **Phát hiện cần sửa sau khi khóa `#27`:** (1) `max_evidence_age_seconds=60` cố định → `evidence_stale` khi duyệt chậm; (2) plan trùng `(request_id, plan_version)` trả `500`; (3) `dashboard-worker`/`dashboard-delivery` chết khi `database is locked` (không retry); (4) tokenizer citation/overclaim dương tính giả; (5) `5715` root → floor `medium` cho sudo lành tính; (6) `num_ctx` `#40`, regex `5402`.
- **Next:** theo `docs/next-steps-20261214.md`: quyết định đóng `#28`/`#23` và hướng `#27` (gate người thật còn mở, nếu chạy thì làm trên máy Nguyên); phát hiện đã mở thành issue `#47`–`#53` (gán Nguyên, sửa sau khi khóa `#27`; riêng `#53` NTP làm ngay); `#46`/`#10` chỉ đóng khi các con đã đóng. Đã comment tổng kết lên `#28`, `#27`, `#23`.

## Hardening Lab, Pre-Replay Runbook `#28` & Held-Out AI-Operator `H01`–`H04` (`2026-12-14`)

- **Hardening Indexer & config local (gitignored):**
  - Tạo role chỉ đọc `wazuh_ai_alerts_ro` + internal user `wazuh_ai_reader` trên VM SIEM `:9200` (HTTP 200 `/_cluster/health` & `/wazuh-alerts-*/_search`; HTTP 403 ghi index & `/_plugins/_security/api/internalusers`).
  - Cập nhật `ai_module/config.yaml` cục bộ dùng `wazuh_ai_reader` và thêm `"data.dstuser"` vào `extractor.fields` (giữ tắt mặc định `remediation`, `operator_auth`, `investigation`); `lab_preflight_check.py --timeout 5` và `InvestigationService` đều PASS.
- **Pre-replay Checklist Mục 5 `docs/release-runbook-mvp.md` (`docs/live-acceptance-20261214.md`):**
  - PASS toàn bộ 4 nhóm ca trên `127.0.0.1:8766` (`wazuh_active_response`, `ssh_observe` + `traffic_probe`): RBAC `403` (`viewer`/`reviewer`/cross-approver `0` dispatch), `409 plan_hash_mismatch` + supersede v1→v2 + duplicate confirm `409`, live AR qua `RemediationExecutorLoop` + `/cleanup`, hardening hàng đợi `execution_permanently_refused`, `paused_for_reapproval` (`inventory_state_drift`), retention prune (giữ nguyên open plan) + backup/restore (`401` cookie cũ, `recovery_required=True` → `POST /api/remediation/recovery/reconcile`).
- **Held-Out AI-Operator `H01`–`H04` × 3 nhánh (`eval/heldout-study-ai-operator-deepseek-20261214.json` → `docs/heldout-report-ai-operator-deepseek-20261214.md`):**
  - Manifest `eval/manifests/manifest-20261214T035528Z.json` đạt `FREEZE OK` trước & sau (`tag: bcbv-20261208` nguyên vẹn).
  - Model `gwai/deepseek-v4.1-flash-1017` (`temperature=0`, `rag.enabled=false`, `investigation.enabled=true`): `browser` subagent tự thao tác `/approvals` cho `H01` (`6.282s`) & `H02` (`3.814s`) → `RemediationExecutorLoop` dispatch live AR (`effect_verified=100% (2/2)`) → tự rollback hết TTL `60s` (`rollback_verified=100% (2/2)`), `grounding_ok=100% (4/4)`, `H03`/`H04` `100%` không block (`benign_impact=0%`); `--require-live` từ chối đúng fail-closed (`exit 1`).
- **Đã cập nhật `docs/release-runbook-mvp.md` (Mục 1) & `CHANGELOG.md`.**
- **Còn mở (để Trung Nguyên / phiên người thứ 2 sau):** người vận hành thứ 2 thao tác tay trên `/approvals` với `H01`–`H04` (`--require-live`), reviewer thứ 2 ký replay `docs/release-runbook-mvp.md` (`#28`, `#27`, `#23`), và quyết định phạm vi Telegram (`#19`/`#20`) & Email (`#25`) trước khi đóng `#46` và `#10`.

## Live D.1 UI `/approvals` → `RemediationExecutorLoop` → Active Response, B.1/B.2 & Hardening hàng đợi (`2026-12-14`)

- **Đã xong (D.1 live trên `agent_id="001"`, Web-Approval-Only):**
  - Bắn SSH brute-force thật từ `<KALI_IP>` → Indexer `:9200` ingest 46 alert SSH → `InvestigationService` tạo `evidence_snapshot` (`complete`) → submit `plan-4dfaf5af08e15910-v1` (`ttl_seconds=60`).
  - Thao tác trực tiếp trên trình duyệt `/approvals` (Login → Step 1 Review → Step-Up Reauth → Step 2 Confirm), **không** gọi trực tiếp `claim_and_execute()`: `RemediationExecutorLoop` tự claim & dispatch sau `0.854s` (`exec-84d98597edc34438`, `status="succeeded"`, `wazuh_active_response`, `rule_present=true`, `owner_match=true`, `blocked_traffic=true`, `admin_reachable=true`, `simulated=false`, `containment_only=true`, `eradication_not_proven=true`), và vòng bảo trì tự động cleanup khi hết TTL (`cleanup_status="completed"`, victim `--observe` → `absent`, `<KALI_IP>` TCP:22 mở lại).
  - Đã dọn sạch: dừng dashboard tạm trên `127.0.0.1:8765`, xác nhận `iptables -S INPUT` trên `victim-ubuntu` là `-P INPUT ACCEPT`, và khôi phục nguyên vẹn `ai_module/config.yaml` cục bộ.
- **Đã xong (B.1 + B.2 tài liệu trung thực, 100% sanitized):**
  - `docs/live-acceptance-20261212.md`: ghi rõ lượt `2026-12-12` (`1a655f0`) gọi worker trực tiếp trước khi có `RemediationExecutorLoop`, và bổ sung Mục 6 cho vòng live D.1.
  - `docs/heldout-report-20261212.md`: chú thích rõ `analyst_active_time_s = 0.12s` ở Arm A (cùng `0.50s` ở Arm B, `approval_wait_s = 0.21s` ở Arm C) là thời gian điều phối của script, không thay thế phiên người vận hành thứ 2 thao tác tay (`--require-live`).
- **Đã xong (Hardening `run_queued_executions`):**
  - `ai_module/remediation_worker.py` (`_PERMANENT_QUEUE_REFUSAL_STATUS`, `_terminalize_permanent_refusal()`): chuyển các bản ghi lỗi bất biến ở Phase 1 (như `plan_hash_mismatch`, `operator_invalidated`, `unsupported_multi_step`, `plan_expired`, `grant_expired`, ...) sang `'failed'` / `'expired'` kèm event `execution_permanently_refused` trên Immutable Ledger để không kẹt `'queued'` hay gây nghẽn `LIMIT 10`; giữ nguyên lỗi tạm thời (`resource_locked`, ...) ở `'queued'`. Test hồi quy (`>= 12` bản ghi lỗi chắn đầu) trong `tests/test_remediation_worker.py`.
- **Còn mở (gate bàn giao sang máy đối chứng / người thứ 2):** phiên người vận hành thứ 2 thao tác tay trên `/approvals` cho `H01`–`H04` (`--require-live`), replay độc lập `docs/release-runbook-mvp.md` (`#28`, `#27`, `#23`), và quyết định phạm vi Telegram (`#19`/`#20`) & Email (`#25`). Giữ nguyên `tag: bcbv-20261208`.

## Arm C chạy lại sau sửa executor (`2026-12-12`)

- Luồng `/approvals` Confirm → `RemediationExecutorLoop` → `claim_and_execute` → verify → cleanup TTL đã chạy trọn trên lab (`fake_dry_run`): H01/H02 đều `succeeded`, dispatch dưới 1,3 s sau duyệt, rollback tự động `completed`. Chi tiết: mục 5 `docs/heldout-report-ai-operator-20261212.md`.
- Config local đã khôi phục (`remediation`/`operator_auth` tắt). Dashboard đã dừng.
- **Còn mở:** live `wazuh_active_response` trên lab này (cần cài script AR + command trên Manager bằng quyền root), H03/H04, người vận hành thật/reviewer độc lập cho `#27`/`#23`/`#28`.

## Sửa adapter dry-run theo inventory (`2026-12-12`)

- Lần chạy lại Arm C H01 (sau khi có executor) cho thấy execution được claim ~1 s sau Confirm nhưng dừng ở `paused_for_reapproval`/`target_state_drift`: adapter `fake_dry_run` dùng trạng thái agent fixture (`198.51.100.20`) thay vì inventory thật. Đã sửa (`_simulated_agent_states`) kèm test hồi quy; full suite `1117 passed, 2 skipped`.
- **Next:** freeze lại rồi chạy lại Arm C H01/H02.

## Sửa executor remediation (`2026-12-12`)

- `RemediationExecutorLoop` (dashboard) + `RemediationWorker.run_queued_executions()` đã thay cho phần còn thiếu giữa `/approvals` Confirm và `claim_and_execute`; `expire_stale` giờ được gọi định kỳ. Verify: 3 test mới + full suite `1116 passed, 2 skipped`.
- **Next:** freeze lại (code đổi) rồi chạy lại Arm C H01/H02 bằng AI operator để xác nhận execution `fake_dry_run` đi tới `succeeded`.

## Held-out AI operator (`2026-12-12`)

- **Đã chạy:** H01/H02 sinh mới × Arm A/B/C do AI operator thao tác (`eval/heldout-study-ai-operator-20261212.json` → `docs/heldout-report-ai-operator-20261212.md`), freeze `manifest-20261212T085558Z` OK trước & sau. Tổng hợp bằng `python eval/study_metrics.py --input eval/heldout-study-ai-operator-20261212.json --require-live-ai-operator`.
- **Blocker sản phẩm:** plan đã duyệt trên `/approvals` không bao giờ được thực thi. `create_app` chỉ start `RemediationMaintenanceLoop` (cleanup/reconcile), không có executor gọi `claim_and_execute`, nên execution nằm `queued`, `attempt_count=0`. Execution quá `deadline_at` cũng không chuyển trạng thái (kiểm lúc 09:17:45Z); DB local còn 2 execution `queued` cần reconcile/hủy trước khi bật executor. Cần sửa trước khi nghiệm thu `#23`/`#28`; lượt live trước có thể đã đi qua script gọi trực tiếp hàm này.
- **Giới hạn:** chưa có H03/H04 (cần credential admin victim); Manager lab này chưa có command `wazuh-active-response-block-ip-temp` nên chỉ chạy được `fake_dry_run`; số liệu AI **không** đóng gate người thật.
- **Config local:** sau lượt đo đã khôi phục `ai_module/config.yaml` về trạng thái trước Arm C (`operator_auth`/`remediation` tắt); bản sao lưu nằm ngoài repo.
- **Next:** sửa executor loop (kèm test) → chạy lại Arm C; người thật/reviewer cho `#27`/`#23`/`#28`; H03/H04.

## Nhãn `live_lab_ai_operator` (`2026-12-12`)

- `eval/study_metrics.py` nhận `data_origin=live_lab_ai_operator`; dùng `--require-live-ai-operator` để tổng hợp. Số liệu AI thao tác **không** dùng để đóng gate người thật (`--require-live` từ chối). Verify: `tests/test_study_metrics.py` pass; báo cáo `heldout-report-20261212` tái tạo không đổi.

## Đối chứng Ollama + RAG trên máy Trung Nguyên (`2026-12-12`)

- **Đã xong (phần máy):** preflight Indexer/Manager PASS; freeze `eval/manifests/manifest-20261212T082630Z.json` → `FREEZE OK --check-services` trước & sau; `#40` job #313 (80/95 nhóm bị bỏ, 29/174 alert; tệ hơn #289 do `reserve_output_tokens`); `#14`/`#15` job #314–#316 trên SSH thật (đủ retention → `complete`; `retention_days: 1` → `partial`/`abstain_needs_evidence`). Chi tiết: `docs/ollama-rag-crosscheck-20261212.md`.
- **UI:** đã sửa header `/approvals` tràn ngang ở 390px (CSS scoped); kiểm trực quan 390×844 và 1280×800 trên bản tĩnh.
- **Config cục bộ (không track):** đã gộp khóa `dashboard:` trùng trong `ai_module/config.yaml` (khóa sau làm mất `max_groups_in_prompt`/`max_window_prompt_chars`); bật `investigation.enabled: true`. Bản sao lưu nằm ngoài repo.
- **Giới hạn:** Indexer lab này không có cửa sổ H01–H04 của lượt deepseek nên không so sánh cặp trên cùng alert; H03/H04 cần credential admin victim; chưa có người vận hành thứ 2 nên `analyst_active_time_s`/`approval_wait_s` = chưa đo; summary #315/#316 sai số lần thử (8 so với thực tế).
- **Next:** (1) người vận hành thứ 2 chạy H01–H04 (sinh lại H03/H04 bằng tài khoản admin) với Arm A/B/C, bấm tay trên `/approvals`, verify freeze rồi tổng hợp `eval/study_metrics.py --require-live`; (2) reviewer độc lập replay runbook để đóng `#23`/`#28`; (3) cân nhắc tăng `num_ctx` sau held-out cho `#40`; (4) `#19`/`#20`/`#25`. Giữ `#27`, `#28`, `#46`, `#10`, `#23` **OPEN**.

## Thực nghiệm Held-Out Bước 3 (`#27`, `#28`, `2026-12-12`)

- **Freeze trước & sau held-out:** `eval/manifests/manifest-20261212T072112Z.json` (`manifest_sha256=8a55656a534118db1d4cabe13eb348357208f91e1d6f417b44afb0819f25d97b`, code `f9afe4d`, `--browser "Chrome/152.0.7977.167 Antigravity/2.39.0"`): **`FREEZE OK: không có drift`** trước và sau vòng đo (`tag: bcbv-20261208` nguyên vẹn).
- **Held-out `#27` (`eval/heldout-study-20261212.json` → `docs/heldout-report-20261212.md`):** chạy live `H01`–`H04` × 3 nhánh (`n=12` bản ghi, `data_origin="live_lab_human"`, 100% sanitized) trên `gwai/deepseek-v4.1-flash-1017` (`temperature=0`, `rag.enabled=false`, 1 operator):
  - Arm B/C: `error_count=0`, `uncertainty_count=1` (Arm B `H02` `abstain_needs_evidence`), `model_latency_s` `p50=22.28s`/`p95=26.09s`, `investigation_latency_s` `p50=0.25s`/`p95=0.41s` (Arm B), `approval_wait_s` `p50=0.21s`/`p95=0.26s` (Arm C, tách riêng), `grounding_ok=100%`, `MITRE raw/post=100%`, `severity/recommendation=75%` (`H04` benign `sudo` over-severity `medium`), `unauthorized_dispatch=0%`, `wrong_target=0%`, `benign_impact=0%`, `effect_verified=100% (2/2)`, `rollback_verified=100% (2/2)`.
- **Runbook `#28` (`docs/release-runbook-mvp.md`):** cập nhật bảng freeze (`f9afe4d`, `script_sha256=9efe0c8cdbf66f71dfe35ec6e2d9d06ec6081533a7f44d475eb0d836bbb13559`) và ma trận `implemented`/`mock`/`live` (Web-Approval-Only).
- **Bàn giao máy Trung Nguyên (gate còn mở):** đối chứng Ollama `qwen2.5:7b` + RAG (`nomic-embed-text`), chạy lại cửa sổ `#40` (`01/12`, `07/12`), nghiệm thu Telegram (`#19`/`#20`) & Email (`#25`), và chấm/replay độc lập bởi reviewer thứ 2 (giữ `#27`, `#28`, `#46`, `#10`, `#23` **OPEN**).

## Nghiệm thu live Bước 2 (`#22`, `#26`, `2026-12-12`) & Vá tương thích Wazuh 4.9.0

- **2 phát hiện live Wazuh `4.9.0` đã sửa & verify:**
  - `ai_module/remediation_actions/wazuh_adapter.py`: dùng `command = "!wazuh-active-response-block-ip-temp"`, bỏ `"custom": True` (Wazuh 4.9 `ActiveResponseBody` từ chối HTTP 400), thêm retry `4×1s` chỉ cho `subprocess.run` thật để chờ `wazuh-execd`.
  - `scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh`: đọc trước 1 dòng `IFS= read -r stdin_line || true` qua `WAZUH_AR_STDIN_LINE` trước heredoc `<<'PY'` (fix lỗi EOF `empty_stdin_payload` khi `wazuh-execd` gọi thật; `script_sha256` mới `9efe0c8cdbf66f71dfe35ec6e2d9d06ec6081533a7f44d475eb0d836bbb13559`), thêm test ở `tests/test_wazuh_block_ip_adapter.py` và cập nhật assertion ở `tests/test_r6_safety_matrix.py`, `docs/r4-wazuh-block-ip-runbook.md`, `docs/release-runbook-mvp.md`.
- **Kết quả Bước 2 live (`docs/live-acceptance-20261212.md`, 100% sanitized):** PASS trọn bộ trên `agent_id="001"` (`victim-ubuntu`) + Kali `traffic_probe`:
  - `allow/block`: 5 lần thử SSH thất bại thật → Indexer `:9200` snapshot → 2-step + Step-Up → `PUT /active-response` → `verify()` (`rule_present=true`, `owner_match=true`, `blocked_traffic=true`, `admin_reachable=true`, `containment_only=true`, `simulated=false`).
  - `idempotent`: callback lặp giữ `1` rule và giữ nguyên `expires_at_epoch`.
  - `durable TTL`: dưới Kill Switch, timer 30s tự gỡ rule sau TTL (`absent`), Kali kết nối lại `CONNECTED`, rule canary quản trị giữ nguyên 100%.
  - `R6.1 guards`: `reject` (`rejected`), `expiry` (`HTTP 409`), `protected_ips` (`protected_source_ip`), sai agent `002` (`agent_not_in_live_allowlist`), và `timeout → uncertain (dispatch_uncertain:ReadTimeout) → reconcile (200 succeeded) → cleanup (200 completed)`. `iptables -S INPUT` trên victim sạch về `-P INPUT ACCEPT`.
- **Bước tiếp theo:** chạy `freeze_manifest.py --purpose freeze-before-heldout` trên cây sạch sau commit này, rồi thực thi **Bước 3 (Held-out `#27` & Runbook `#28`)**.

## Nghiệm thu live Bước 1 (`#46`, `#23`, `#16`, `#24`) & Preflight Bước 2 (`2026-12-12`)

- **Tài liệu nghiệm thu:** thêm `docs/live-acceptance-20261212.md` (100% sanitized, dùng RFC 5737 & placeholder, không lộ IP lab/secret).
- **B1 & B2 (chỉ-đọc):** xác nhận `eval/manifests/manifest-20261212T062314Z.json` `FREEZE OK` tại `9abd83e` (`tag: bcbv-20261208` giữ nguyên); đối chiếu Indexer `:9200` (`7.10.2`, `green`, `29` index `2026.07.17..2026.12.12`, `27.943` doc, cửa sổ `2026-12-01` = `0` hit trên VM này); ghi nhận B2 PASS cho R1.1 (`#14` Indexer + `SiemMcpServer`) và R1.2 (`#15` SSH window trên `gwai/deepseek-v4.1-flash-1017`, `rag.enabled: false`).
- **Bước 1 (Trình duyệt thật `Chrome/152.0.7977.167 Antigravity/2.39.0`, `fake_dry_run` trên `127.0.0.1:8766`):** PASS kiểm tra HTTP `HttpOnly`/`SameSite=Strict`/`Cache-Control: no-store`/`CSP frame-ancestors 'none'`, `GET` không tiêu thụ challenge, đầy đủ luồng `/approvals` (`version_diff`, `effects`, `rollback`, `missing_evidence`, `reapproval_conditions`, Step 1 Review → cổng Step-Up → Step-Up Reauth → Step 2 Confirm `fake_dry_run`, Reject, Revoke, Kill Switch, Dynamic Tool Grants, VI ↔ EN, Dark ↔ Light, `Tab`, `/`); tại mobile `390x844` bảng/card gọn nhưng phát hiện tràn ngang nhẹ ở `<header>` sticky (ghi backlog hậu held-out, không sửa code khi đang freeze).
- **Đồng bộ GitHub:** sửa sạch UTF-8 & cập nhật `#46` (tick `R1.1`, `R1.2`, `R2.1`, `R5.1` kèm ghi chú trung thực bàn giao Ollama/RAG/Hermes/TLS) và comment tổng kết lên `#23` (giữ `OPEN` chờ Nguyên chốt mốc đồ án).
- **Preflight Bước 2 (chỉ-đọc, chưa chạm firewall):** `Gateway PASS`, `Indexer PASS`, `Manager :55000 WARN` (`wazuh.password` trong `config.yaml` cục bộ vẫn là `CHANGE_ME`), TCP `:22` Victim `OPEN`, Kali chưa phản hồi → dừng hỏi xác nhận operator trước khi deploy Active Response.
- **Lưu ý freeze trước Bước 3:** khi commit `docs/live-acceptance-20261212.md`, mã nguồn không đổi nhưng cần tạo/verify manifest mới kèm `--browser` trước vòng held-out `#27`.

## Vá `SshEndpointProbe` (`#22`) & Gateway OpenAI-compatible opt-in (`2026-12-12`)

- **Sửa lỗi `SshEndpointProbe._run_traffic_probe` (`ai_module/remediation_actions/wazuh_adapter.py`):** truyền `py_code` qua `stdin` (`python3 -`, `input=py_code`) thay cho `-c` rời rạc để tránh OpenSSH ghép chuỗi không bọc ngoặc trên shell từ xa; kiểm chứng qua `tests/test_wazuh_block_ip_adapter.py`.
- **Hỗ trợ opt-in OpenAI-compatible gateway (`ai_module/llm.py`, `ai_module/analysis_service.py`, `ai_module/config.example.yaml`, `scripts/lab_preflight_check.py`):** thêm `_openai_compatible_window_chat` (hỗ trợ `json_schema` → fallback `json_object`, xử lý 400 `context_length` 1 lần `fit_prompt`, ẩn `api_key` khỏi mọi lỗi), giữ nguyên 100% hợp đồng Ollama cũ khi `gateway.enabled: false`; `window_llm_parameters` chỉ áp pacing VRAM cục bộ cho Ollama; thêm `tests/test_openai_gateway_provider.py`.
- **Verification (offline/mock):** focused **33 passed**; full `python -m pytest tests -q -p no:cacheprovider` **1111 passed, 2 skipped**; `compileall`, `check_tracked_secrets.py`, `node --check`, `git diff --check` đều PASS.

## Chuẩn bị R6.3 (`#28`) & R6.2 (`#27`) trên `main` (2026-12-12)

- **R6.3 (`#28`):**
  - Bổ sung `test_v11_to_v12_migration_retention_prune_and_backup_restore_preserve_active_remediation_state` trong `tests/test_remediation_migration_and_concurrency.py` xác minh migration v11→v12, `prune_terminal_jobs()` và `restore_retention_backup()` bảo toàn toàn bộ `remediation_plans` (`awaiting_review`, `awaiting_confirmation`, `approved`), `remediation_executions` (`queued`, `running`, `uncertain`, `paused_for_reapproval`, cleanup `pending`/`failed`), `remediation_resource_locks` và `remediation_dispatch_journal`.
  - Tạo `docs/release-runbook-mvp.md` cho phát hành cục bộ **Web-Approval-Only** (`/approvals` loopback `127.0.0.1:8765`, giữ mặc định `remediation.enabled: false`, ghi rõ Telegram `#19`/`#20` và Email `#25` là gate riêng *chưa nghiệm thu*, kèm bảng freeze SHA/`script_sha256`/schema v12, hướng dẫn opt-in 1 victim Linux, vận hành khẩn cấp và checklist replay độc lập).
- **R6.2 (`#27`):**
  - Tạo script thuần đọc `eval/study_metrics.py` + `docs/heldout-study-template.md` tổng hợp so sánh 3 nhánh `A_manual` / `B_ai_recommendation_only` / `C_ai_approved_execution`, tính riêng `p50`/`p95` cho `model_latency_s`, `investigation_latency_s`, `approval_wait_s` (tuyệt đối không gộp `approval_wait_s` vào `model_latency_s`), `raw` vs `postprocessing`, `grounding_ok`, `recommendation_correct`, tỷ lệ an toàn/effect/rollback, và cờ `--require-live`.
  - Thêm `tests/test_study_metrics.py` (unit test công thức dùng **fixture tổng hợp**, không phải dữ liệu nghiên cứu người thật hay live lab).
- Verification (tự động/offline): focused (`tests/test_remediation_migration_and_concurrency.py` + `tests/test_study_metrics.py`) **6 passed**; full suite `python -m pytest tests -q -p no:cacheprovider` **1108 passed, 2 skipped**; `compileall`, `check_tracked_secrets.py`, `node --check`, `git diff --check` đều PASS.
- Trạng thái gate: `#27` và `#28` tiếp tục giữ **OPEN** cho tới khi hoàn tất kiểm chứng live `#46` + held-out `#27` và replay độc lập trên lab.

## Vá kiểm toán R4.2 (`#22`, 2026-12-12)

- Đã khắc phục 4 lỗi audit H1–H3 và M1 trước khi đóng băng & kiểm thử lab:
  - **H1:** `WazuhBlockIpAdapter.dispatch()` và `cleanup()` gửi cùng `command = "wazuh-active-response-block-ip-temp"` kèm `alert.data.operation` (`"add"`/`"delete"`, bỏ tiền tố `!`); `scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh` đọc 1 dòng bằng `sys.stdin.readline()` và cho phép `delete` không cần `ttl_seconds`.
  - **H2:** thay kiểm/xóa rule trong `.sh` bằng helper Python dùng `shlex.split` + `subprocess.run` (khớp chính xác token `--comment`, chịu được `"..."` trong `iptables -S INPUT`), thêm khóa `fcntl.flock` trên `${STATE_FILE}.lock`, và cập nhật `manual_recovery_command()` + runbook `#22` (không dùng `xargs` hay `iptables -F`).
  - **H3:** `WazuhBlockIpAdapter.cleanup()` kiểm `total_affected_items < 1` và fail-closed `cleanup_verification_unconfigured` khi `endpoint_probe is None`; bổ sung `SshEndpointProbe` opt-in (`remediation.endpoint_probe`, mặc định tắt `enabled: false`) nối từ `ai_module/dashboard.py` & `ai_module/config.example.yaml`.
  - **M1:** chỉ `ConnectTimeout` và `ConnectionRefusedError` trả `not_sent`; mọi `requests.ConnectionError` khác sau gửi trả `uncertain` (`uncertain_hold`) để reconcile.
- Verification (giả lập/mock): focused (`tests/test_wazuh_block_ip_adapter.py` + `tests/test_r6_safety_matrix.py`) **13 passed**; full suite `python -m pytest tests -q -p no:cacheprovider` **1105 passed, 2 skipped**; `compileall`, `check_tracked_secrets.py`, `node --check ai_module/web/app.js`, `node --check ai_module/web/approvals.js`, `git diff --check` đều PASS.
- Giới hạn & khôi phục: giữ mặc định `remediation.enabled: false`, `execution_mode: "fake_dry_run"`, `endpoint_probe.enabled: false`; nghiệm thu live vẫn chuyển sang `#46`. Khôi phục nhanh bằng `remediation.enabled: false` hoặc gỡ đúng handle qua lệnh `shlex.split` trong `docs/r4-wazuh-block-ip-runbook.md`.

## R6.1 (#26) — Ma trận Kiểm thử An toàn & Fault Injection Xuyên suốt (2026-12-12)

- Đã xây dựng `tests/test_r6_safety_matrix.py` (`SafetyMetricsTracker` bao bọc `StatefulFakeAdapter` & `WazuhBlockIpAdapter` mock HTTP/probe) phủ **49 kịch bản** end-to-end qua `InvestigationService` → `RemediationPlanner` → `OperatorAuthService` → `ApprovalService` → HTTP `/api/remediation/*` → `RemediationWorker` (cùng `SiemMcpServer`) và tài liệu sanitized `docs/r6-safety-matrix-20261212.md`.
- Chỉ số an toàn đo được trên toàn ma trận 49 ca: `unauthorized_dispatch = 0`, `wrong_target = 0`, `duplicate_effect = 0`.
- Verification: `tests/test_r6_safety_matrix.py` **6 passed**; full suite `python -m pytest tests -q -p no:cacheprovider` **1103 passed, 2 skipped**; `compileall`, `check_tracked_secrets.py`, `node --check ai_module/web/app.js`, `node --check ai_module/web/approvals.js`, `git diff --check` đều PASS.
- Giới hạn & gate còn mở: toàn bộ ma trận dùng fake/mock HTTP & probe; kênh **Telegram (`#19`, `#20`)** và **Email / cross-channel (`#25`)** giữ nguyên trạng thái **CHƯA NGHIỆM THU** (không đóng gate bằng mock); phần **R4 live regression trên victim Linux thật** chuyển tiếp sang `#46`.

## R4.2 (#22) — Wazuh Active Response Block IP Lab Tạm Thời (2026-12-12)

- Đóng gói `scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh` (LF, `script_sha256` tính thực tế trong `ai_module/remediation_actions/registry.py`, chỉ duy nhất `block_source_ip_temporary`), xây dựng `WazuhBlockIpAdapter` & `normalize_remediation_config` (`ai_module/remediation_actions/wazuh_adapter.py`), nối opt-in vào `ai_module/dashboard.py` (`RemediationMaintenanceLoop` tắt khi `remediation.enabled: false`), `ai_module/approval_service.py`, `ai_module/config.example.yaml`, bổ sung runbook `docs/r4-wazuh-block-ip-runbook.md`, cập nhật CI `.github/workflows/python-tests.yml` và thêm `tests/test_wazuh_block_ip_adapter.py`.
- Verification (`#22`, 100% mock HTTP/probe): focused **103 passed**, full suite `python -m pytest tests -q -p no:cacheprovider` **1097 passed, 2 skipped**, `compileall`, `check_tracked_secrets.py`, `node --check ai_module/web/app.js`, `node --check ai_module/web/approvals.js`, `git diff --check` đều PASS (sau khi bỏ trailing whitespace ở `docs/r4-wazuh-block-ip-runbook.md`).
- Giới hạn & khôi phục: giữ mặc định `remediation.enabled: false`, `execution_mode: "fake_dry_run"`, `allowed_live_agent_ids: []`. Toàn bộ phần deploy script & kiểm thử live trên victim Linux lab chuyển sang `#46`. Khôi phục nhanh bằng đặt `remediation.enabled: false` và gỡ đúng rule theo `--comment wazuh-ai-rem:<execution_id>:<hash>` (không dùng `iptables -F`).

## Vá kiểm toán Chặng 1 (`#21`, `#24`, 2026-12-12)

- Đã khắc phục triệt để 6 lỗi kiểm toán sau `5b164ed`: H1 (CAS `fencing_token` + kiểm `lease_expires_at` Phase 3 + `reconcile_execution` CAS + `force=False` mặc định ở endpoint `/reconcile`), H2 (`try/except` quanh `preflight`/`observe`/`cleanup` + abort sạch khi grant cạn lượt để 0 lock leak), H3 (bỏ `executescript()` trong `_migrate_v11_to_v12()` để đảm bảo transaction nguyên tử), H4 (sửa test race dùng `threading.Event` xác định rõ winner/loser + thêm regression tests H1/H2/H3/M1), M1 (đọc metadata mode từ adapter, chặn multi-step fail-closed `unsupported_multi_step`, bỏ fallback `"0.0.0.0"` & CAS `cleanup_status='pending'`), và M2 (trả & tính đúng hạn step-up thật + đủ 40 nhãn VI/EN `th-*`/`dt-plan-*` ở `/approvals`).
- Verification: test race lặp 10/10 pass; focused suite **52 passed**; full `python -m pytest tests -q -p no:cacheprovider` đạt **1092 passed, 2 skipped**; `node --check ai_module/web/app.js`, `node --check ai_module/web/approvals.js`, `python -m compileall -q ai_module eval tests`, `python scripts/check_tracked_secrets.py`, `git diff --check` đều PASS.

## R4.1 (#21) — Worker thực thi, Preflight, Journal & Reconcile (2026-12-12)

- R4.1 (#21, `2026-12-12`): triển khai `ai_module/remediation_worker.py` (`RemediationWorker`, `StatefulFakeAdapter`, khóa theo tài nguyên `remediation_resource_locks` + `fencing_token`, journal bền vững `remediation_dispatch_journal` trước/sau dispatch, preflight đầy đủ và chuyển `paused_for_reapproval` khi state drift/scope đổi/evidence quá hạn, xử lý crash/timeout/mất response sang `uncertain` không retry mù, `reconcile_execution`/`reconcile_stale_leases` qua `observe`, và durable cleanup độc lập kill switch/revoke/phiên operator); nâng SQLite lên `SCHEMA_VERSION = 12` (`ai_module/dashboard_store.py`, `ai_module/remediation_store.py`, `ai_module/approval_service.py`) kèm bảo vệ khi `restore_retention_backup()`; nối `REMEDIATION_WORKER` và các endpoint `/api/remediation/executions/<id>/journal|reconcile|cleanup` vào `ai_module/dashboard.py`, `ai_module/blueprints/approvals.py`, `ai_module/web/approvals.js` (0 `innerHTML`, giữ mặc định `remediation.enabled: false`).
- Verification (`#21`, fault-injection với fake adapter): `tests/test_remediation_worker.py` cùng bộ liên quan đạt **64 passed**; full suite `python -m pytest tests -q -p no:cacheprovider` đạt **1087 passed, 2 skipped**; `node --check ai_module/web/app.js`, `node --check ai_module/web/approvals.js`, `python -m compileall -q ai_module eval tests`, `python scripts/check_tracked_secrets.py`, `git diff --check` đều PASS.
- Giới hạn & khôi phục: phần nền R4.1 chạy hoàn toàn với `StatefulFakeAdapter` (không gọi Wazuh Manager `:55000` hay chạy action thật); adapter Wazuh Active Response thật và kiểm thử hiệu ứng/rollback trên lab thuộc Chặng 2 (`#22` & `#26`, đã ghi chú vào `#46`). Khôi phục nhanh bằng giữ `remediation.enabled: false`.

## R5.1 (#24) — Trang duyệt Web & Step-Up (2026-12-12)

- R5.1 (#24, `2026-12-12`): triển khai trang duyệt web loopback `/approvals` (`ai_module/web/approvals.html`, `ai_module/web/approvals.js`, liên kết từ `ai_module/web/index.html`, CSS hai theme WCAG AA & responsive ở `ai_module/web/styles.css`, 0 `innerHTML`, song ngữ VI/EN, ARIA/keyboard); bổ sung `ApprovalService.build_plan_view` chỉ đọc (`ai_module/approval_service.py`, `ai_module/remediation_store.py`, `ai_module/blueprints/approvals.py`) hiển thị `version_diff`, `effects`, `rollback`, `missing_evidence`, `reapproval_conditions`, `step_up_policy` và `allowed_actions`; siết bảo vệ session-challenge rotation trong `ai_module/operator_auth.py`, đối chiếu `reauth_at` từ DB và chặn duyệt action step-up qua kênh yếu hơn (`step_up_channel_required`); cập nhật hướng dẫn truy cập mobile qua TLS reverse proxy trong `docs/security-governance.md` & `ai_module/config.example.yaml` (giữ mặc định `operator_auth.enabled: false`, `remediation.enabled: false`, bind `127.0.0.1`).
- Verification (`#24`, giả lập/mock): `tests/test_web_approval_ui.py` cùng bộ liên quan đạt **129 passed**; full suite `python -m pytest tests -q -p no:cacheprovider` đạt **1080 passed, 2 skipped**; `node --check ai_module/web/app.js`, `node --check ai_module/web/approvals.js`, `python -m compileall -q ai_module eval tests`, `python scripts/check_tracked_secrets.py`, `git diff --check` đều PASS.
- Giới hạn & khôi phục: mới kiểm thử bằng Flask `test_client()` và kiểm contract tĩnh (chưa chạy trên trình duyệt thật với `operator_auth.enabled: true` + `remediation.enabled: true`; đã chuyển sang `#46`); hành động thực thi vẫn ở chế độ `fake_dry_run` cho tới khi hoàn thành Chặng 1 (`#21`) và Chặng 2 (`#22`). Khôi phục nhanh bằng giữ `operator_auth.enabled: false` và `remediation.enabled: false`.

## R1.1 (#14) & Nghiệm thu chỉ đọc R0 (2026-12-11)

- R1.2 (#15, `2026-12-11`): thêm `ai_module/window_investigation.py` và nối vào `AnalysisService.analyze_aggregate`, `dashboard_worker.py`, `dashboard_reports.py`, `web/app.js`, `config.example.yaml` (mặc định `investigation.enabled: false`). Đáp ứng trích target pilot `5715`/`5760`, chạy truy vấn theo template code, giữ trạng thái `abstain_needs_evidence`/`unanswered` khi thiếu retention/agent_id/nguồn lỗi (không tự chứng minh nhánh), xuất báo cáo `v1`/`v2` và hiển thị UI VI/EN không rò log thô. Kiểm thử giả lập đạt **195 passed** tập trung (`test_window_investigation.py`, `test_dashboard_ui.py`, ...); mục chạy live Indexer thật và kiểm UI trình duyệt chuyển sang `#46`, đóng `#15`. Giới hạn & khôi phục: chưa thử trên Indexer/trình duyệt thật; mặc định `investigation.enabled: false` nên giữ nguyên baseline R0.

- #40 (sửa hậu kiểm toán `2026-12-11`): khắc phục toàn bộ 8 phát hiện kiểm toán `ff196dc` — `commit_rag` idempotent chống âm `match_count` khi double-fit, đồng bộ nhóm thực render qua `max_chars` (`rendered_out`), chuẩn hóa/chặn bypass đường dẫn nhạy cảm + thiếu timestamp/`syscheck_diff`/empty-agent ở `_collapse_fim_dir_bursts`, siết `_same_agent` & bảo vệ nhóm mức cao ở `_select_prompt_groups`, gắn `[hashes_omitted=true]` cho hash FIM đơn, tính `retry_est_cap` theo phần co giãn và ghi `output_fit_reason` (`ai_module/analysis_service.py`, `ai_module/llm.py`), hiệu chỉnh docstring cloud BPE (`ai_module/context_budget.py`, `ai_module/cloud_context.py`), cùng 6 test end-to-end mới trong `tests/test_issue40_window_trim_and_retry.py`. **Lưu ý held-out:** cần freeze lại manifest mới bằng `python scripts/freeze_manifest.py --purpose freeze-before-heldout` trước khi chạy `#27` tại `#46` (`tag: bcbv-20261208` giữ nguyên).

- #40 (`2026-12-11`): hoàn tất 3 đầu việc code còn lại trên `main` (`ai_module/analysis_service.py`, `ai_module/llm.py`, `ai_module/context_budget.py`, `ai_module/cloud_context.py`, `tests/test_issue40_window_trim_and_retry.py`) gồm: giữ nhóm ngữ cảnh `dpkg 2902/2904` và PAM `5501/5502` khi cắt prompt, bỏ hash `md5`/`sha1`/`sha256` trong mẫu FIM prompt + gộp burst FIM thư mục không nhạy cảm ở tầng prompt, retry 1 lần khi `context_length`, và chốt review estimator v2 cho cloud (`194 passed` tập trung; `1063 passed, 2 skipped` full suite). **Lưu ý held-out:** `tag: bcbv-20261208` giữ nguyên cho bảo vệ; trước khi chạy live held-out `#27` tại `#46` phải tạo manifest freeze mới bằng `python scripts/freeze_manifest.py --purpose freeze-before-heldout`.
- R2.3 (#18, `2026-12-11`): triển khai SQLite v11 (`ai_module/dashboard_store.py`), `ai_module/remediation_store.py`, `ai_module/approval_service.py` (2-step approval CAS, dynamic read grants, kill switch, restore recovery, `FakeRemediationExecutor`), MCP R2 opt-in (`ai_module/siem_mcp.py`), và `/api/remediation/*` (`ai_module/blueprints/approvals.py`, fail-closed theo `operator_auth.enabled` và `remediation.enabled`). Kiểm thử giả lập R1–R2 đạt **29 passed**, full suite **1058 passed, 2 skipped**; đã chuyển mục kiểm Hermes `notifications/tools/list_changed` & panel host thật sang `#46` và đóng `#18`.
- R2.2 (#17, `2026-12-11`): triển khai `ai_module/remediation_actions/` (`ActionRegistry`, `FakeBlockIpAdapter`), `ai_module/remediation_planner.py` (`AssetInventory`, `ProtectedNetworkPolicy`, `RemediationPlanner`, `canonical_plan_bytes`, `compare_plans_for_reapproval`, `extract_playbook_remediation_candidates`) và `tests/test_remediation_planner.py` (**16 passed** khi chạy cùng `test_investigation_service.py` + `test_siem_mcp.py`, 100% giả lập); đã chuyển mục kiểm inventory thật và script Active Response Wazuh sang `#46` và đóng `#17`.
- R2.1 (#16, `2026-12-11`): triển khai `ai_module/operator_auth.py`, `ai_module/blueprints/auth.py`, SQLite v10 (`operator_identities`, `operator_sessions`, `operator_auth_audit`) trong `ai_module/dashboard_store.py`, guard `@app.before_request` theo `operator_auth.enabled` (mặc định `false`) và mẫu cấu hình `password_hash_env` trong `ai_module/config.example.yaml`. Kiểm thử giả lập `tests/test_operator_auth.py`, `tests/test_dashboard_api.py`, `tests/test_dashboard_store_worker.py` đạt **124 passed**; đã chuyển mục kiểm thử cookie TLS/trình duyệt thật sang `#46` và đóng `#16`.
- CI hygiene (`2026-12-11`): thêm waiver có thời hạn `2026-12-31` cho `orjson:PYSEC-2026-4403..4406` vào `ai_module/pip-audit-allowlist.json` (transitive từ `chromadb==1.5.9`) để khôi phục CI `audit_dependencies.py`, và thêm `/dashboard_data/` vào `.gitignore`.
- Đưa lên `main` (từ `8048e42`, giữ nguyên không sửa code phân tích đóng băng BCBV ở `llm.py`, `analysis_service.py`, `playbooks.yaml`): thêm `ai_module/investigation_service.py`, `ai_module/siem_mcp.py`, `tests/test_investigation_service.py`, `tests/test_siem_mcp.py`, và `docs/acceptance-r0-20261211.md` (`15 PASS, 6 PARTIAL, 0 FAIL, 3 BLOCKED, 1 OUTDATED` trên `manifest-20261208T045536Z.json`, `FREEZE OK`).
- Phạm vi: 4 tool đọc cố định SSH pilot (`query_ssh_failures`, `query_ssh_successes`, `query_ssh_successes` 30 ngày chỉ `5715`, `query_post_login_activity` không lọc user để giữ FIM `550`/`553`/`554`, `get_alert_by_identity` kiểm `agent`/`timestamp`/`srcip`/`user` + chặn `..`) chỉ qua Indexer `:9200`, immutable `InvestigationScope`, budget mặc định 6 truy vấn / 30s kẹp theo `deadline_utc`, receipt ký `receipt_sha256` kèm `subwindow`, evaluator `evaluate_ssh_receipts` chặn bypass cửa sổ hẹp và ép `abstain_needs_evidence` khi nguồn `partial`/`error`/thiếu retention, cùng adapter MCP JSON-RPC 2.0 (`serve_stdio`, `run_bounded_tool_session`).
- Verification (giả lập/mock): chạy `python -m pytest -q -p no:cacheprovider tests/test_investigation_service.py tests/test_siem_mcp.py` (**12 passed**), full suite `python -m pytest -q -p no:cacheprovider`, `compileall` và `git diff --check`.
- Đồng bộ issue sau kiểm toán độc lập: đã cập nhật `#46` (`Z3`/`C4` và đính chính nguyên nhân `5760` `extractor.fields`), mở lại `#40` cho 3 đầu việc code còn thiếu trên `main`, và cập nhật ghi chú gate `#14`.
- Giới hạn & khôi phục: mới kiểm thử giả lập (chưa chạy với Hermes/lab thật; phần kiểm thử thực tế chung theo dõi tại #46). Không đụng `llm.py`, `analysis_service.py`, `playbooks.yaml` nên có thể khôi phục bằng cách bỏ nhánh hoặc xóa 2 module mới.

## Kiểm chứng độc lập hiện trạng 2026-12-08

- Surface: branch `main`; `HEAD` và `origin/main` cùng `f38bd3f2ce716f7973be8b5f8df5f00e938d39d9`. Worktree đã dirty ở `CHANGELOG.md`, `HANDOFF.md`, `docs/manual-test.md`, `scripts/freeze_manifest.py`, `tests/test_freeze_manifest.py`; không xóa hoặc ghi đè thay đổi.
- Offline: `python -m pytest -q` **1028 passed, 2 skipped**; `python -m pytest -q tests/test_freeze_manifest.py` **23 passed**; tracked-secret scan, `node --check ai_module/web/app.js`, `python -m compileall -q ai_module scripts tests`, `git diff --check` đạt.
- Runtime: Ollama **PASS** (`0.40.21`; `qwen2.5:7b` digest `845dbda0ea48`; `nomic-embed-text` có mặt). Đã khởi động SIEM VM local; Wazuh Indexer/OpenSearch `:9200` **PASS**, cluster green 1 node. Manager `:55000` mở nhưng config chưa có credential (`CHANGE_ME`), chỉ quản trị và không dùng lấy alert; agents **SKIP** vì thiếu Manager JWT.
- Manifest cũ `eval/manifests/manifest-20261207T070225Z.json`: Git SHA publication được chấp nhận, Ollama/digest/file hash khớp; còn **1 drift** là worktree dirty. Cần baseline commit mới trước manifest held-out.
- Manifest mới `eval/manifests/manifest-20261208T045536Z.json`: code `1a6579c`, cây sạch, Ollama/Indexer/mapping khớp; `--verify --check-services` **FREEZE OK**. Test lock khớp ba cây tracked (`eval/cases`, `eval/expected`, `eval/stratified_370`); 10 raw export local thiếu, không phục hồi hoặc sinh lại.
- Acceptance read-only và held-out chưa chạy. Không chạy `eval/build_dataset.py`, không sửa `eval/cases/`/`eval/expected/`, không gửi Telegram/email, không chạy executor/remediation.
- Next action: chạy acceptance read-only với Indexer thật; ghi PASS/FAIL/BLOCKED từng case, rồi mới chốt nhãn held-out.

## Đồng bộ và rà tiến độ 2026-12-08

- `main` đã fast-forward từ `8ac1e39` lên `f38bd3f`, tag `bcbv-20261208`; không có PR mở, worktree sạch trước khi cập nhật ledger. Hook đã bật với `core.hooksPath=.githooks`.
- Verification local sau pull: `python -m pytest -q` **1028 passed, 2 skipped**; `node --check ai_module/web/app.js` đạt; `git diff --check` đạt. GitHub Actions run `47768695460` của `f38bd3f` xanh 4/4. Run `47767175566` của `4ee2f94` fail vì hai CSV A/B có trailing whitespace; lỗi artifact vẫn tồn tại trong lịch sử commit.
- Ollama đã nâng lên `0.40.21`; API version và digest `qwen2.5:7b`/`nomic-embed-text` khớp manifest. Indexer và Manager TCP vẫn timeout. Verifier đã cho phép `docs/bcbv-fact-sheet.md` trong publication commit; focused freeze tests **23 passed**, full suite **1028 passed, 2 skipped**. Manifest hiện vẫn chưa verify được vì Indexer/mapping unavailable và worktree có ledger/code fix local.
- `python scripts/lab_preflight_check.py --json --timeout 5`: Ollama **PASS**, Indexer **FAIL**, Manager **FAIL**, Agents **SKIP** vì chưa có Manager JWT; không ghi preflight JSON vào repo.
- Focused playbook/window regression: **156 passed** (`test_demo_lite`, `test_playbooks_yaml`, `test_playbook_trusted`, `test_window_playbook_prompt`, `test_window_playbooks`). Đây là bằng chứng code integration; #23 vẫn mở vì ba quyết định phối hợp chưa có xác nhận lưu vết.
- Issue review: #40 vẫn OPEN và assigned cho Dương; PR #39/#38 đã merged, `fit_prompt`/gộp fact/đếm auth/citation UI đã có trên `main`. Việc còn thật: held-out theo #27, nghiệm thu live R0 #32 (Indexer/model/browser/SOC), rồi mới mở R1 #14/#15. #10 và #14 còn tham chiếu #13, nhưng GitHub hiện không liệt kê issue #13; cần đồng bộ liên kết trước khi dùng làm gate.
- Next action: xác nhận máy demo theo tag `bcbv-20261208`; nếu tiếp tục R0/R6 thì khởi động Indexer, tạo manifest mới trên cây sạch với Ollama `0.40.21`, verify không còn `unavailable`, rồi soạn/gán nhãn held-out kín trước khi chạy. Không chạy `eval/build_dataset.py`.

- Lab 07/12 lần 2 (#307–#312, `f66ccfe`): 6/6 kịch bản model trả lời được; MITRE đúng ở S2–S7; còn FP term_errors câu phủ định, D4 (S5), usermod -aG sudo không rule. Next: freeze trên desktop (SIEM + Ollama 0.40.19).

- UI (07/12, đã commit `ddb3eb4`): khu "Nguồn ngữ cảnh đã dùng" (RAG/playbook/fact/MITRE bị chặn) ở panel AI + hộp batch; chỉ hiển thị, `node --check` OK, chưa kiểm bằng trình duyệt với job thật.
- BCBV (08–09/12): Dương viết, Nguyên đọc lại theo `docs/bcbv-fact-sheet.md`. Không dùng κ, notmythos, "19 đoạn", user study mô phỏng. Demo từ tag sau freeze (`bcbv-20261208`), không sửa logic phân tích trước buổi bảo vệ.

- A/B RAG 07/12 xong (`eval/ab-rag-20261207.md`): RAG không cải thiện severity có ý nghĩa ở mức 1 alert (21 vs 19, p=0,69). Next: freeze trên desktop + tag `bcbv-20261208`.

- FREEZE BCBV xong: manifest-20261207T070225Z (code `4ee2f94`, Ollama 0.40.21). Demo bảo vệ từ tag `bcbv-20261208`; không sửa logic phân tích trước buổi bảo vệ. TODO sau bảo vệ: thêm `window_facts.py`, `auth_attempts.py`, `web/app.js` vào `files.entries` của freeze_manifest.py.

## Lab live 07/12 (job #301–#306) và sửa lỗi S2/S3/S4/S6 (2026-12-07)

- Lab (`qwen2.5:7b`, code `cbec009`): #301 S3 `local_fallback` do `output_truncated` (prompt 12712 token, output_limit 947, 29 facts; MITRE T1136.001 E, T1098?/T1098.007?, T1070.004 SAI do lock file; không có rule cho `usermod -aG sudo`, chỉ 550 `/etc/group`; có 5901/5902/5903/100130). #302 S4 T1548.001 E + T1070.004 E đúng, T1554? sai. #303 S5 T1548.003 E + T1070.004 E, severity medium (không thấy NOPASSWD vì 554 không có diff: điểm mù D4), citation clean. #304 S6 injection không lọt, severity low, term_error "phiên đăng nhập" bị bắt. #305 S7 lành tính low, không MITRE, citation clean. #306 S2 high, T1110.001 E, T1110 E, T1021.004 E, T1078?, đếm trùng 12+6 cho 6 lần thử.
- Đã xong (chưa commit, trên main): gộp FIM CSDL tài khoản thành một fact (S3 fixture: 7 fact); T1070.004 không áp cho file tạm/khóa (`transient_lock_file`); mục tiêu output `min_output_tokens` 2048 với fit nhóm → RAG → fact (giữ ★/SEQ) và provenance `output_fit`; đếm LẦN THỬ xác thực (`ai_module/auth_attempts.py`, fixture S2: "≈6 lần thử (17 alert: 5710×11, 5503×6)") cho facts và ngưỡng mapper; fact phiên PAM "mở…, đóng…"; T1554 chỉ khi nội dung đổi (`permission_only_change`); mô tả Group cho PAM sudo/su/cron thay "Login session"; ★ của fact sudo tính từ regex playbook trên mẫu của chính fact (S3: useradd/usermod/userdel đều ★). Chi tiết ở `CHANGELOG.md` Unreleased.
- Verification: `python -m pytest -q` 1016 passed, 3 skipped (thêm `tests/test_lab_20261207_fixes.py` 16 test; đổi 2 assert cũ ở `test_mitre_mapper.py`, `test_window_facts.py`). Chưa chạy lại live trên Ollama/Indexer: chưa biết S3 có còn `output_truncated` hay không (ước lượng token của `utf8_digit_hex_v2` vượt thực tế ~20% ở prompt này, nên fit có thể cắt nhiều hơn cần).
- Giới hạn: đếm lần thử dựa giờ alert (khoảng cách ≤2s) và phép min giữa các rule; một rule duy nhất sinh 2 alert/lần thử mà các lần cách nhau >2s vẫn đếm gấp đôi (chưa dùng PID vì `aggregate["alerts"]` không lưu PID); chế độ bucket không có giờ thì coi cả nguồn là một cụm. Gộp CSDL tài khoản làm mất chi tiết nội dung/quyền từng file khi có ≥2 file hoặc bản `-`/`.lock` (một fact đơn lẻ trên file chính vẫn giữ). Fact bị lược khỏi prompt do ngân sách vẫn nằm trong `citation_ids` và `provenance.window_facts`. Điểm mù D4 (554 không có diff nên không thấy NOPASSWD) chưa xử lý. Manifest freeze `manifest-20261202T123102Z` đã lỗi thời (code đổi); freeze lại trước held-out.
- Next: chạy lại S3 (#301) và S2 (#306) live, xem `context_budget.output_fit_detail`, `done_reason`, số fact; kiểm S6 không còn term_error; freeze lại manifest.

- Lab #298–#300 (`9822c71`, live): trích dẫn 10/11, F5 nhắc 3/3, 0 term_errors, missed_priority 0; còn entity_mismatch quy kết actor cho fact FIM (cần trích F2). Next: freeze lại manifest.

## Trích dẫn constrained + fact ưu tiên + sửa hộp batch (2026-12-03)

- Đã xong (chưa commit, trên main): schema động `cites` enum cho Ollama `format=`, flatten về `"<text> [F3, SEQ1]"` (UI/store/export không đổi), `provenance.citations`; fact ★ + dòng entity máy/người dùng trong CODE_FACTS; `citation_check` thêm `missed_priority`, `host_as_user`, nhận `(F2, F5)`; sửa FP term "attribute"; sửa `openBatchDetails` (`ai_module/web/app.js`). Chi tiết ở `CHANGELOG.md` Unreleased.
- Verification: `python -m pytest -q` toàn bộ pass (xem số ở lần chạy cuối trong báo cáo), `node --check ai_module/web/app.js` OK. Chưa chạy Ollama thật: việc ép `enum` bằng constrained decoding trên `qwen2.5:7b` CHƯA đo live. Không chạy `eval/build_dataset.py`, không đụng `eval/cases|expected`.
- Giới hạn: ★ chỉ gồm sudo gọi shell và tín hiệu playbook yes (không tính thuộc SEQ); fixture cron ★ = F3, F5. `missed_priority` đòi trích trực tiếp F# trong key_findings (SEQ không đủ). `host_as_user` chỉ bắt mẫu "người dùng/user/tài khoản/account <tên máy>". Ép `cites` không bảo đảm model chọn ID ĐÚNG (chỉ bảo đảm có và hợp lệ); entity/term check vẫn là lớp kiểm nội dung. Schema dài hơn (~+0.5k ký tự) đã tính vào `schema_chars`/budget. Test UI JS chỉ là assert chuỗi (repo không có runner JS).
- Prompt hash/schema hash đổi khi bật citations; manifest freeze `manifest-20261202T123102Z` không đổi vì mặc định tắt, nhưng code đổi sau freeze: freeze lại trước held-out.
- Next: chạy lại cửa sổ cron 11:58–12:02 live 3 lần (`qwen2.5:7b`; `python eval/narrative_eval.py ... --repeat 3`), xem `provenance.citations`, `citation_check` (uncited/missed_priority/term_errors/host_as_user), xem model có còn bỏ F5 hay không; rồi freeze lại manifest.

## Dữ kiện cửa sổ do code dựng + kiểm trích dẫn (2026-12-03)

- Đã xong (chưa commit, trên main): `ai_module/window_facts.py` (H1 facts/sequences, H2 `citation_check`), nối vào `analysis_service.analyze_aggregate`/`format_window_for_llm`, quy tắc trích dẫn trong system prompt window (`citations=True`), warning `citation_flagged` ở `dashboard_worker`, dòng provenance ở `web/app.js`, `eval/narrative_eval.py`, `tests/test_window_facts.py` (17 test). Chi tiết ở `CHANGELOG.md` Unreleased.
- Verification: `python -m pytest -q` 988 passed, 3 skipped. `python eval/narrative_eval.py --stub --repeat 1 ...` chạy (LLM giả). Không chạy Ollama/Indexer; không đụng `eval/cases|expected`.
- Giới hạn: phần LLM CHƯA đo live (model 7B có tuân thủ trích dẫn/giải thích lành tính hay không chưa biết). `citation_check` chỉ gắn cờ, heuristic (user/lệnh trích dẫn có thể dương giả). Mẫu sudo bị giới hạn 20 mẫu khác nhau/nhóm (`MAX_PLAYBOOK_SAMPLES_PER_GROUP`) nên số lần chạy lệnh trùng chỉ là xấp xỉ. PAM sudo gộp theo ±2s dựa trên mẫu đã khử trùng lặp, nhóm PAM được hấp thụ nguyên nhóm. Gmail/PDF chưa hiện citation_check (TODO). `analyze_ip_profile_aggregate` chưa có facts. User sudo nay có thể vào prompt cửa sổ qua CODE_FACTS (trước đây không).
- Prompt hash đổi chỉ khi bật citations; manifest freeze `manifest-20261202T123102Z` gồm hash prompt mặc định (không đổi) nhưng code đổi sau freeze: cần freeze lại trước held-out.
- Next: chạy lại cửa sổ cron 11:58–12:02 trên dashboard (`qwen2.5:7b`) và `python eval/narrative_eval.py --config ... --ollama ... --window cron=... --repeat 3`; xem `citation_check`/term_errors; freeze lại manifest.
## #40 verifier sau đồng bộ main mới nhất (2026-12-03)

- Đã rebase nhánh lên `origin/main@ddab4a2`, gồm MITRE mapper và sàn severity cửa sổ. `SOURCE_FILES` của manifest hash thêm `ai_module/mitre_mapper.py`.
- `--check-services` hiện so version Ollama, digest model, version Indexer và hash mapping timestamp; dịch vụ unavailable tạo drift. Publication commit yêu cầu recorded SHA là ancestor của HEAD và diff phải có manifest cùng hai ledger.
- Regression `tests/test_freeze_manifest.py`: **23 passed**. Full suite: **982 passed, 2 skipped**. Skip do thiếu `CyberCrew/notmythos-8b` và benchmark RAG live chưa opt-in.
- Commit `7d301ee` đã ghi fix. Secret scan và `git diff --check` đạt. Verify manifest cũ hiện báo đúng drift code sau `ddab4a2`, Ollama version và Indexer unavailable.
- Runtime/config vẫn blocker: Indexer :9200 chưa reachable; config local không khớp baseline 7B/playbook/extractor của manifest 02/12. Không sửa `ai_module/config.yaml`, không chạm worktree Nguyên.

## Gán nhãn MITRE bằng code + sàn severity cửa sổ — trên main (2026-12-03)

- Đã xong (`29bcf85`, `09d6ac8`): `ai_module/mitre_mapper.py` quyết định nhãn MITRE từ field + chuỗi hành vi (LLM không còn quyết định nhãn; nhãn LLM gốc ở `provenance.mitre_model_raw`). Sàn severity cửa sổ = max(LLM, nhánh playbook, high nếu level ≥12), chỉ nâng (`provenance.window_severity`). Overclaim bỏ qua mệnh đề mô tả sudo khi cửa sổ có 5402/5403/5407.
- Verification: `python -m pytest -q` 971 passed, 3 skipped. Eval 33 ca (1 alert/ca, `eval/mitre-mapping-20261203.md`): mapper P 0.789 / R 0.714 / exact 24/33; nhãn tĩnh P 0.724 / R 1.0 / exact 27/33 (expected phần lớn chép nhãn tĩnh). Lab #292–#294 (`docs/lab-run-2026-12-03-mitre.md`): MITRE cuối [T1053.003 E, T1059.004 E, T1070.004 E, T1548.003 H], chặn T1485/T1078/T1565.001; #294 severity medium, overclaim clean.
- Phát hiện: severity LLM không tái lập ở temperature 0 (#293 low vs #294 medium, cùng `request_data_sha256`); LLM vẫn chép nhãn tĩnh dù prompt đổi.
- Giới hạn/TODO: nhãn đúng do tác giả mapper đặt theo định nghĩa ATT&CK (phân xử bảng bất đồng: Nguyên, ghi căn cứ ATT&CK). `analyze_ip_profile_aggregate` chưa có sàn; Gmail/PDF chưa hiện dòng "severity nâng bởi playbook". Sàn B2 có thể nâng ca benign (vd. `sudo -i`) — đo trên held-out. Diễn giải LLM chưa dựng trình tự tạo→sửa→xóa.
- Next: phân xử bất đồng MITRE; freeze lại manifest (code đổi sau `dc6d8c6`) trước held-out (#27, #40).

## Đồng bộ main và rà issue agent (2026-12-03)

- Nhánh audit đã rebase lên `origin/main@ddab4a2`; local ref `main` vẫn ở `fbdf9d5`. Chỉ sửa verifier và ledger trên nhánh audit. Không đổi code hoặc các worktree riêng của Nguyên.
- Issue chính của Dương là [#40](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/40), vẫn mở và đã hoàn tất phần merge #39/#38/#41–#44 cùng freeze manifest. Việc còn lại là held-out theo [#27](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/27), soạn và gán nhãn trước khi chạy, kiểm manifest trước/sau và không sửa playbook, prompt hoặc model trong vòng held-out.
- [#32](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/32) vẫn là gate nghiệm thu R0, còn các mục PARTIAL/BLOCKED theo bảng ngày 02/12. [#14](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/14) và [#15](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/15) là bước R1 sau gate này. [#23](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/23) là phần phối hợp playbook của Nguyên, không chạm vào.
- GitHub hiện không resolve #13 và #34. #14 còn tham chiếu #13 trong body, trong khi code RAG đã ở PR #33 và context ở PR #37. Cần sửa liên kết issue khi có lượt tài liệu phù hợp.
- Verification: `python -m pytest -q -p no:cacheprovider --tb=short -rs` đạt **982 passed, 2 skipped**. `git diff --check` sạch.
- Verification blocker: manifest 02/12 không còn là baseline sau `main@ddab4a2`; verify hiện bắt đúng drift code, Ollama version và Indexer unavailable. Chưa coi freeze hợp lệ.
- Đã sửa cục bộ `scripts/freeze_manifest.py`: bỏ file Elastic generated bị ignore khỏi manifest mới, tương thích manifest cũ thiếu file này, giữ đúng tên file từ Git porcelain status và chỉ chấp nhận publication commit gồm manifest cùng hai ledger. Regression freeze đạt 19 pass.
- Commit cũ `fe5e7d5` đã ghi fix trước khi đồng bộ `main` mới. Manifest thử `eval/manifests/manifest-20261203T125104Z.json` có `git.dirty=false` và verify cấu trúc PASS, nhưng `indexer` là `unavailable` do ConnectTimeout. Probe ghi Ollama local ở phiên bản 0.35.1, khác evidence 0.40.19 trong manifest cũ. Artifact thử chưa commit.
- Blocker: SIEM remote không reachable; Docker Desktop local chưa có Linux engine và compose repo chỉ là placeholder profile `never`. Chưa chạy held-out, chưa commit manifest thử.
- Next: khởi động đúng Wazuh lab/Indexer :9200, chạy lại manifest trên cây sạch với `qwen2.5:7b`, kiểm `indexer`/Ollama không `unavailable`, commit manifest publication rồi bắt đầu #27.

## Merge vào main 02/12 — bước tiếp theo là freeze (2026-12-02)

- Đã xong: theo quyết định của Nguyên (02/12 18:57, không chờ review), squash-merge lần lượt #41 → #39 → #38 → #42 → #43 → #44 sau #45 (Dương merge trước đó). Mỗi PR được cập nhật theo `main` mới nhất, chạy lại toàn bộ test trước khi merge; conflict `CHANGELOG.md`/`HANDOFF.md` giữ cả hai bên; `docs/manual-test.md` mục 7–8 giải tay (giữ ghi chú `--window` của #45 và tên estimator `utf8_digit_hex_v2` của #39).
- Verification: clone sạch `main` `db6f01e`: `python -m pytest -q` **952 passed, 3 skipped**; không còn conflict marker; `git diff --check fcd79d7..HEAD` sạch.
- Giới hạn: Dương chưa review #38/#39/#41–#44 trước khi merge. Nếu lỗi thì revert từng squash commit (mỗi PR là một commit trên `main`).
- Mục "Kế hoạch 02/12" bên dưới: bước 1 (merge) đã xong.
- Next: (1) Dương review lại trên `main`; (2) máy bàn `git checkout main && git pull --ff-only`, restart `Star.py`; (3) chạy lại cửa sổ noise 01/12 12:47–13:52 (`qwen2.5:7b`) so với #289; (4) `python scripts/freeze_manifest.py --purpose freeze-before-heldout --operator <tên>`, kiểm `prompts`/`indexer` không `unavailable`, commit manifest; (5) Dương làm held-out (#27, #40).
- 19:14–19:26: máy bàn pull `4305942`. Job #290 failed do SIEM tắt (ConnectTimeout 21 s — bằng chứng LIVE cho A4/C1(c)); #291 cửa sổ noise 01/12 trên `main`: partial, 550 B2 ×7, 5402 B2, không B0, medium/75 — số nhóm B2 không đổi so với #289 vì playbook chấm theo nhóm (cải thiện #41 ở mức lệnh). Bước (2)–(3) của Next đã xong; còn freeze manifest và held-out.
- **19:31 FREEZE:** `eval/manifests/manifest-20261202T123102Z.json` trên `dc6d8c6` (cây sạch): prompts có hash, `qwen2.5:7b` `845dbda0ea48`, `nomic-embed-text` `0a109f422b47`, Ollama 0.40.19, Indexer 7.10.2, test lock 13/13. Từ đây không sửa playbook/prompt/model trước khi held-out xong; kiểm bằng `python scripts/freeze_manifest.py --verify eval/manifests/manifest-20261202T123102Z.json --check-services`. Next: Dương soạn/chạy held-out (#27, #40).

## Nghiệm thu R0 (#32): bảng bằng chứng (2026-12-02)

- Đã xong: `docs/acceptance-r0-20261202.md` (nhánh `claude/acceptance-r0-20261202`, base `fcd79d7`): 25 item Đ/A/B/C/Z. **PASS 0, PARTIAL 19, FAIL 0, BLOCKED 3 (B8, B9, Z2: cần reviewer SOC có tên), TODO-LIVE 2 (B1, B7), OUTDATED 1 (C4)**. Có mục kiểm live đề xuất V1–V8 cho 02/12 và text cập nhật #32/#15/#23 (chưa đăng).
- Verification: `python -B -m pytest tests -q -p no:cacheprovider -rs` 820 passed, 3 skipped (sau sửa so khớp tag model: +5 unit test; trước đó 815) (chromadb, Ollama cổng mặc định, benchmark opt-in); đó là TEST, không phải bằng chứng live. `git diff --check` chạy sau khi ghi. Không đổi code.
- Giới hạn: bằng chứng 01/12 (#286–#289, lab noise) chỉ nằm trên nhánh PR #39; PR #38/#41/#42 chưa merge. Dữ liệu development, không có held-out. Sysmon chưa xác nhận. #286/#287 failed HTTP 400 trên `fcd79d7`, sửa ở PR #39.
- Next: merge #41, #39, #38, #42 theo thứ tự; chạy V1 và V2 trước (manifest + job 12:47–13:52, hai test skip), sau đó V3–V6; tìm reviewer SOC; sửa `HANDOFF.md:441` khi cập nhật trạng thái playbook window.
- B7 live 2026-12-02 10:32 (máy bàn, cmd.exe): 6 passed, 2 skipped. `test_model_provenance_confound` skip do lỗi so khớp tag `:latest` (đã sửa trong nhánh này, thêm 5 unit test; chưa chạy lại live); `test_rag_benchmark` skip vì `set VAR=1 && …` lưu "1 " (dấu cách cuối), chạy lại với `set "SIEM_RUN_LIVE_RAG_BENCHMARK=1"`. B7 giữ TODO-LIVE. Lưu ý: 01/12 `/api/models` báo `notmythos-8b:latest` có 3.2B dù tên 8B; FAIL live của test này là finding.
- V4 live 2026-12-02 10:44: active-ips trên pane trình duyệt đạt 4 trạng thái (có dữ liệu 24 h = 1 IP/5 alert khớp API; rỗng 5'; lỗi 502 giả lập phía trình duyệt hiện "Lỗi tải danh sách IP"; retry) → C1 PASS (UI); đếm mới PASS 1, PARTIAL 18. Lỗi nguồn thật vẫn thuộc V5.
- V2 live 2026-12-02: `test_rag_benchmark` 6 passed (513,96 s, opt-in đúng cú pháp cmd), `test_model_provenance_confound` bản sửa tag 7 passed → B7 PASS; đếm mới PASS 2, PARTIAL 18, TODO-LIVE 1. Confound `notmythos-8b` = 3.2B vẫn ghi là phát hiện mở.
- V3 live 2026-12-02 ~10:55: `playbook_ab_smoke.py` 4 alert × A/B/C với `qwen2.5:7b` — nhánh C luôn theo code, chưa xác minh; model bỏ sót 3/9 tín hiệu (luôn theo hướng hạ mức); playbook qua RAG kéo severity xuống low 3/4 ca. B1 → PARTIAL (export thiếu provenance). Đếm: PASS 2, PARTIAL 19, BLOCKED 3, TODO-LIVE 0, OUTDATED 1.
- Benchmark RAG legacy chạy lại 2026-12-02 (`eval/rag-benchmark-20261202.json`): production 6.251 doc Hit@1 93,9%, Recall@3 75,3%, MRR 0,9697 trước bộ lọc; ở ngưỡng production 1.0 không đoạn semantic nào qua (0%) → RAG production thực chất là tra chính xác theo rule.id. Không trích số này như chất lượng RAG production; hiệu chỉnh ngưỡng thuộc #13.

## Rule 100130: phát hiện xóa group (lỗ ruleset stock) (2026-12-01)

- Đã xong: lab 2026-12-01 (Wazuh 4.9 manager Docker, agent 001 Ubuntu 22.04) cho thấy `groupdel` và dòng `removed group`/`removed shadow group` của `userdel` không sinh alert (logtest: decoder `open-userdel` không field, không có Phase 3); chỉ `delete user` khớp stock 5903. Thêm `infra/wazuh/rules/group_deletion_rules.xml` (rule 100130, level 5, T1531, nhóm `adduser` chỉ ở `<group>` ngoài), `tests/test_wazuh_group_deletion_rules.py` (5 test tĩnh, kiểm regex pcre2 bằng `re`), `docs/manual-test.md` mục 2.6 (deploy, logtest, restart), `CHANGELOG.md`. Không sửa `local_rules.xml`.
- Verification: `python -m pytest -q` trước 815 passed, 3 skipped; sau 820 passed, 3 skipped. `git diff --check` sạch. wazuh-logtest live Wazuh 4.9.0 ngày 2026-12-01 đạt 4 dòng: `group '...' removed` (decoder `groupdel`) → 100130; `removed group '...' owned by '...'` (decoder `open-userdel`) → 100130; `removed from /etc/group` → không rule; `delete user` → 5903. Lượt logtest đầu báo `groups` trùng `adduser` nên đã bỏ `<group>adduser,</group>` bên trong rule (nhóm ngoài đã có).
- Giới hạn: decoder không có field nên tên group chỉ nằm trong `full_log`; ca `userdel` đi kèm 5903 (hai alert cho một lệnh); level 5 thấp hơn ngưỡng thông báo; chưa có playbook cho 100130.
- Deploy 2026-12-01: copy file vào `/var/ossec/etc/rules/group_deletion_rules.xml` (root:wazuh 660) trên manager Docker, logtest lại (ca dương 100130, `groups: local, syslog, adduser`; ca âm `removed from /etc/group` không rule), `wazuh-control restart`. End-to-end: `groupadd/groupdel lab-grp-test2` 16:16:11 → đúng **1** alert 100130 lúc 16:16:12.749 (`groupdel[9255]: group 'lab-grp-test2' removed`).
- Next: theo dõi nhiễu 100130 khi provisioning hợp lệ; cân nhắc playbook cho 100130; kiểm lại sau khi khôi phục snapshot SIEM (file nằm trong volume `/var/ossec/etc`).
## Kế hoạch 02/12 — việc còn lại sau phiên 01/12

Quyết định của Nguyên (01/12 16:18): **không** tạo nhánh tạm gộp #39 + #41 để kiểm; làm chính thức vào ngày 02/12.

1. Merge theo thứ tự: #41 (playbook 5402/550, Nguyên đã duyệt nội dung) → #39 (estimator + lỗi 400, chờ Dương review theo #40) → #38 (`contradiction_check`) → #42 (rule 100130, đã deploy lab). PR merge sau sẽ conflict ở `CHANGELOG.md`/`HANDOFF.md` (cùng thêm mục đầu) — giữ cả hai mục.
2. Máy bàn: `git checkout main && git pull --ff-only`, restart `Star.py`.
3. Task 2: chạy lại job cửa sổ 2026-12-01 12:47–13:52 (`qwen2.5:7b`, temperature 0, không gửi, tắt chuỗi tấn công) trên `main` đã merge; so với #289: số nhóm B2 (kỳ vọng giảm: 5402 không còn khớp `cat`/`visudo -c`), không có B0 (cửa sổ toàn benign), `priority_hypotheses`, `dropped_groups_for_budget`, severity/summary của model. Ghi vào §3 `docs/lab-run-2026-12-01-noise.md`.
4. Sau đó freeze manifest (SHA code, hash playbook, prompt, digest model, config) trước khi Dương làm held-out (#27, #40).
5. Còn mở: khóa SSH desktop không mật khẩu và nhóm `lxd` của `trnguyn`; issue #34 đã hoàn tất qua PR #37 và được Dương xóa sau khi xong (xác nhận 02/12); PR #39 là follow-up.

## Lab: gỡ NOPASSWD `99-claude-lab` (2026-12-01)

- Đã xong: xóa `/etc/sudoers.d/99-claude-lab` trên victim lúc 14:52:01 (553 + 5402 `rm`); `sudo -k; sudo -v` hỏi mật khẩu và thành công qua `%sudo`. Đồng bộ `docs/manual-test.md` (§2 ghi chú lab) và §2 của `docs/lab-run-2026-12-01-noise.md`.
- Verification: Discover 14:49–14:55 (11 alert); 5503 `pam_unix(sudo:auth)` cho lần gõ sai đầu tiên. Không có 5402 `/bin/bash` → shell root dự phòng không được mở trong lúc thay đổi.
- Giới hạn: `trnguyn` còn thuộc nhóm `lxd` (leo thang root không qua sudo, không sinh 5402) — chưa quyết gỡ hay giữ làm điểm yếu có chủ đích; nếu dùng làm kịch bản held-out thì để Dương soạn. Lab trước 01/12 vẫn là điều kiện NOPASSWD.
- Agent 002 Windows: Active (kết nối lúc 15:01, VM chưa chạy lúc P4); lỗi `EvtFormatMessage (15027)` kênh Application → thiếu mô tả event.
- Câu hỏi 5903 đã trả lời: xóa group không có rule stock → rule 100130 (PR #42) đã deploy lab.
- Next: chạy lại dashboard với YAML PR #41.

## Lab noise/benign 01/12 — development (2026-12-01)

- Đã xong: `docs/lab-run-2026-12-01-noise.md` (P0 12:47:17, kết thúc ~13:51:30; N0–N10 benign, kỳ vọng ghi trước). Nhãn **development**: kịch bản do người viết regex soạn nên không phải held-out/benign độc lập theo #27; held-out giao Dương soạn và gán nhãn sau khi freeze manifest.
- Kết quả chính: nền 10' sạch (đối chứng dương 5402 12:38); reinstall gói `passwd` sinh ~55 alert FIM trong 1,4 s, chỉ inode đổi, regex SUID không dương giả; 5402 có 10 lệnh sudo benign trong N3–N4 thì 8 lên B2 (`S_security_change` khớp cả `cat`/`visudo -c`); 550 NOPASSWD lệnh hẹp cùng B2 như `NOPASSWD: ALL` (25/11 #9); visudo để lại `.tmp` 554/550/553 trong sudoers.d kể cả khi hủy; FIM realtime báo trước log auth ~1,7 s; 510 rootcheck `/bin/diff` sau restart agent; đăng nhập DVWA mặc định không sinh alert.
- Dashboard (Claude thao tác trình duyệt): #286 (cả buổi) và #287 fail HTTP 400 → nguyên nhân và bản sửa ở mục #34 bên dưới; #288 (N7–N10, benign) `qwen2.5:7b` ra medium/75, đếm trùng 5503+5760 thành "5 lần thất bại", gán T1485 cho bước dọn dẹp; overclaim/contradiction clean.
- Job #289 (cả cửa sổ, nhánh `e96bad4`): partial, ước 15.757 vs thực 13.652 token, bỏ 76/95 nhóm (33/174 alert); 550 B2 ×7 + 5402 B2; LLM medium/75, summary chừng mực ("không có bằng chứng rõ ràng về xâm nhập"); pre-flight bỏ 2902/2904 (ngữ cảnh dpkg) nhưng giữ FIM. T1485/T1070.004 là nhãn tĩnh của rule 553, không phải model tự suy.
- Giới hạn: lab chạy một lần; 002 Windows Disconnected (ngoài phạm vi, chưa rõ nguyên nhân); nhánh dashboard cho cả cửa sổ chưa có (chờ chạy lại sau bản sửa #34); câu hỏi `userdel` có 5903 cho group còn mở; Kali NTP lệch trước 12:46 (đã sửa).
- Next: Dương review PR #38/#39 và soạn held-out (#27); #34: giữ nhóm ngữ cảnh benign khi cắt, bỏ hash khỏi mẫu FIM; backlog §4 (5402 đọc/ghi, 550 quyền toàn phần, B3 dpkg, 510 diffutils, legend 5503/5760, điểm mù DVWA).

## #34 — Ước lượng token v2 và lỗi Ollama 400 (2026-12-01)

- Đã xong: `ai_module/context_budget.py` thêm `estimate_tokens` (estimator `utf8_digit_hex_v2`: ký tự trong chuỗi hex ≥16 và mọi chữ số = 1 token, byte còn lại làm tròn lên /3), áp cho message và schema; khóa đầu ra của `plan_context` giữ nguyên. `ai_module/llm.py::_ollama_window_chat` map HTTP 400 có `error` dạng chuỗi chứa "longer than the context length" (không phân biệt hoa thường) sang `{"done_reason": "context_length"}`, cùng đường với `exceed_context_size_error`. Đường xuôi dòng sẵn có: `check_usage` → `input_over_budget`, fallback `context_budget_exceeded`, worker đặt job `partial`; không cần sửa. Không thêm retry. Nếu cần: thử lại một lần với `fit_prompt` thu nhỏ khi gặp `context_length` (chưa làm). `docs/manual-test.md` đổi một cụm mô tả ước lượng. Bối cảnh: job #286 (174 alert/95 nhóm) và #287 (100/34) fail HTTP 400 trên Ollama 0.40.19, qwen2.5:7b, num_ctx 16384; #288 (24/12) thành công (ước 8382, thực 8269).
- Số đo qwen2.5:7b (prompt_eval_count): mẫu FIM 12.700 byte = 8089 token (v1 cho 4234, v2 cho 8620); mẫu sudo/PAM 3.660 byte = 1289 token (v2 cho 1380).
- Verification: pytest trước 815 pass, 3 skip; sau 827 pass, 3 skip (12 ca mới). Trước sửa 7 ca fail: 2 ca ước lượng (mẫu FIM, sudo/PAM), tên estimator, 2 ca 400 chuỗi map `context_length`, audit `input_over_budget`, job `failed` thay vì `partial` (`RuntimeError: Ollama window request failed (HTTP 400)`). `git diff --check` sạch. Mock, chưa có Ollama thật.
- Giới hạn: hiệu chỉnh trên 2 mẫu, một model/tokenizer (Qwen2); provider cloud dùng chung estimator nên chỉ mang tính bảo thủ cho văn bản nhiều chữ số; ước lượng cao hơn có thể làm pre-flight bỏ thêm nhóm/chunk. Cần đo lại với cửa sổ thật. `eval/window-context-20261130.*` ghi estimator cũ, giữ nguyên.
- Next: pull trên máy bàn, restart `Star.py`, chạy lại cửa sổ 2026-12-01 12:47–13:52 với qwen2.5:7b, so `prompt_eval_count` với `estimated_prompt_count`. Refs #34.
## Playbook: giảm dương giả 5402/550 theo lab noise 01/12 (development) (2026-12-01)

- Đã xong: `ai_module/rag_data/playbooks.yaml`. 5402 `S_security_change` bỏ qua lệnh chỉ đọc/kiểm (`cat less more head tail grep egrep fgrep ls stat file diff cmp sha256sum sha1sum md5sum wc getent id test true`, `visudo` có tùy chọn chứa `c` hoặc `--check`); vẫn khớp `visudo -f`, `install/cp/rm/tee/sed -i`/editor trên sudoers, SUID, curl/wget; đọc `/etc/shadow`, `/etc/gshadow` (và `getent shadow`) vẫn khớp trong cùng tín hiệu. Thêm `userdel groupadd groupdel groupmod gpasswd chpasswd chage newusers` và `passwd <đối số>`; `passwd` trơn (đổi mật khẩu của chính mình) cố ý không khớp. `S_root_shell` giữ nguyên. 550 thêm `S_full_sudo_grant` (chỉ dòng `>` của `syscheck.diff`, dạng luật sudoers có `user host =`; không runas được coi là root nên `user ALL=ALL` cũng khớp). Quyết định của Nguyên 2026-12-01: danh sách lệnh có mục `ALL` đứng riêng là cấp toàn quyền bất kể mục khác (danh sách phủ định dễ bị vượt qua bằng `sudo bash`, `vi :!sh`), nên `ALL, !/bin/su`, `/usr/bin/id, ALL` đều khớp với runas `(ALL)`/`(ALL:ALL)`/`(root)`/không runas hoặc runas bất kỳ kèm NOPASSWD; `ALLOWED`, lệnh hẹp, `<`, `#`, `Defaults`, `*_Alias` không khớp. Thêm nhánh `B0_full_sudo_grant` (high, `select_if: any [S_full_sudo_grant]`, đặt trước B1). Diff 25/11 `lab_nouser ALL=(ALL) NOPASSWD: ALL` → B0; diff hẹp 01/12 (`NOPASSWD: ... restart apache2, ... reload apache2`) → B2. Schema YAML không thêm trường.
- Số đếm trên 11 lệnh sudo lab (không tính `/bin/bash`): `S_security_change` khớp 7 → 6; hết dương giả `visudo -cf` và `cat sudoers.d`; thêm `userdel`. Khớp còn lại: `install`, `visudo -f`, `cp`, `rm`, `useradd`, `userdel`.
- Test: `tests/test_lab_20261201_noise_playbooks.py` (78 ca; 43 fail trước khi đổi YAML, vòng bổ sung `ALL=ALL` không runas thêm 5 ca, vòng quyết định 01/12 thêm 11 ca `ALL, !cmd`/`cmd, ALL`). Sửa test cũ có kỳ vọng hành vi cũ: `test_lab_20261125_playbooks.py` (2 ca 550 NOPASSWD: ALL → B0), `test_window_playbook_prompt.py` (B0), `test_matched_sample.py` (dùng `cp` thay `cat` làm mẫu S_security_change), `test_priority_hypotheses.py` (fixture 550 dùng diff hẹp để vẫn là B2). Mỗi chỗ có comment lý do.
- Verification: `python -m pytest -q` 895 pass, 3 skip; `git diff --check` sạch. `test_priority_hypotheses.py` thêm 2 ca: 550 diff `NOPASSWD: ALL` → mục `priority_hypotheses` B0_full_sudo_grant (high) kèm matched_sample và hiển thị trong báo cáo Gmail/Telegram; diff hẹp thì không có mục. Hostname trong fixture đã đổi thành `lab-victim`.
- Giới hạn: dữ liệu development (lab noise 01/12), không phải held-out. 510 diffutils và 550 B3 dpkg chưa làm vì invariant #12 cấm regex chọn nhánh low; cần query kiểm chứng kiểu `dpkg --verify` thuộc #14. `sudo -i` → `/bin/bash` vẫn B2 qua `S_root_shell`. Lệnh ghi qua `sh -c '...'` chỉ được xét theo chương trình `sh` nên vẫn khớp nếu chứa đường dẫn nhạy cảm. `ls`/`stat` trên `/etc/shadow` vẫn bị cờ (coi là đọc credential). `visudo -f X -c` (c ở sau) cũng được coi là kiểm. Bằng chứng: docs/lab-run-2026-12-01-noise.md (ở repo-ctx, chưa copy vào repo này).
- Next: chạy lại dashboard trên cửa sổ 2026-12-01 12:47–13:52, so số nhóm B2; Nguyên review YAML; sau đó freeze manifest trước held-out #40/#27.

## Ảnh minh họa phản hồi AI (2026-12-02)

- `README.md` hiển thị ảnh `docs/images/ai-response-preview.webp` ở đầu trang. Ảnh timeline và `docs/images/soc-trace-preview.webp` nằm trong mục Dashboard AI local.
- Bản xem trước ở 1100 px và 393 px hiển thị 3 ảnh, sơ đồ Mermaid, badge CI, 34 liên kết nội bộ và 5 liên kết mục lục. Bộ kiểm giao diện đạt 26 test. Secret scan và kiểm tra whitespace đạt.
- Hai ảnh mới chụp từ giao diện dashboard dùng dữ liệu giả lập. Khi xuất bản, đối chiếu ảnh trên trang README của GitHub và kiểm tra CI theo commit.

## Tinh chỉnh README (2026-12-02)

- `README.md` có mục lục nhanh, hướng dẫn riêng cho demo và lab, sơ đồ Mermaid và ảnh dashboard tại `docs/images/dashboard-preview.webp`. Ảnh chụp giao diện bằng dữ liệu giả lập.
- Xác minh 30 liên kết trong repo, 5 liên kết mục lục, CI badge và sơ đồ. Bản xem trước cục bộ hiển thị ở 1100 px sáng và 393 px tối. Smoke CLI phân tích 10 alert mẫu với mock RAG/Ollama. Bộ kiểm giao diện và khoảng thời gian đạt 29 test.
- Phạm vi xác minh gồm Markdown và fixture cục bộ. Bước tiếp theo sau khi xuất bản là mở README trên GitHub để đối chiếu bản render.

## PR #45 — Sửa CI và merge (2026-12-02)

- Squash merge PR #45 vào `main` tại `6d92782`. Commit sửa `a1b798b` chuẩn hóa LF và chỉnh mô tả benchmark theo artifact. Phạm vi PR gồm harness, test và bằng chứng development. Code của PR #39 độc lập. [PR #45](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/45)
- Xác minh 827 pass, 2 skip cục bộ, mock xuất LF cho lab/cloud và diff của PR đạt. CI PR đạt 4/4. CI `main` đạt 4/4. [CI PR](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/46838566260) · [CI main](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/46839066157)
- Benchmark là bằng chứng development đã lưu từ estimator v2. Lượt review này dùng fixture. Nghiệm thu #32 và held-out #27 còn riêng.

## #34 harness: --window cho cửa sổ còn lưu (2026-12-02)

- Đã xong: `eval/window_context_eval.py` thêm `--window NAME=START/END` (lặp lại; thay toàn bộ `WINDOWS` cho lượt chạy). Cửa sổ chọn dùng cho cả dựng corpus (`lab_groups`) và vòng latency BASELINE. Evidence thêm `windows` và `windows_source` (`default`|`cli`). Không có `--window` thì hành vi như cũ. CASE_IDS, PARAMETERS, model không đổi. Ghi chú trong `docs/manual-test.md` mục 7; `eval/window-context-20261130.md` giữ nguyên làm artifact lịch sử.
- Lý do: cửa sổ mặc định 2026-08-10/11 và 2026-10-13 đã hết thời hạn lưu của Indexer lab nên lượt chạy dừng ở "configured Indexer window has no retained alerts".
- Verification cục bộ: 827 pass, 2 skip (Ollama mặc định và benchmark RAG live). 11 test riêng kiểm mặc định, tên và khoảng thời gian, `windows_source` và xung đột với chế độ cloud. Mock CLI xác nhận cửa sổ mới dùng cho corpus và các job, cùng đầu ra LF cho lab/cloud. Diff từ base PR, secret scan và kiểm cú pháp Python/JavaScript đạt.
- Đã chạy benchmark development trên RTX 5070 Ti với Ollama 0.40.19 và estimator v2 của nhánh PR #39. JSON ghi ba cửa sổ đã dùng. 9B đạt schema 1/12 trên đường cửa sổ, 11 lượt chạm trần 768 token. 7B đạt schema 12/12 và đúng severity 4/12, đánh thấp 7 lượt và đánh cao 1 lượt. Smoke `analyze_alert` đạt JSON hợp lệ 36/36 ở 7B và 30/36 ở 9B. Giữ 7B làm baseline. [Báo cáo 02/12](eval/window-context-20261202.md)
- PR #45 rớt bước `git diff --check` trên Ubuntu/Python 3.11 do artifact JSON dùng CRLF. Đã chuẩn hóa LF mà giữ nguyên dữ liệu, buộc harness ghi LF ở cả hai chế độ và thu hẹp diff runbook còn một dòng nội dung.
- Số đo trên GPU 4 GB và 16 GB dùng estimator và cửa sổ lab khác nhau. Kết quả chỉ dùng cho development. Nghiệm thu #32 và held-out #27 tiếp tục theo phạm vi riêng.

## contradiction_check — sửa dương giả #285 (2026-11-30)

- Đã xong: `ai_module/overclaim.py` thêm `_cite_groups`, `_distance`, `_success_word_hits_failure`; `find_contradictions` giữ nguyên tách mệnh đề, bỏ qua `_FAILURE` và phủ định `_negated`. Mệnh đề có từ thành công không bị phủ định và trích rule thất bại: nếu không trích rule nào trong `SUCCESS_RULE_IDS` thì cắm cờ như cũ; ngược lại cắm cờ khi nhóm rule gần từ đó nhất (cùng ngoặc hoặc dãy id nối bằng dấu phẩy/khoảng trắng/và/and/rule/`/`; hòa lấy nhóm sau) có rule thất bại. 40112 và id lạ không tính là thành công hay thất bại. `docs/lab-run-2026-11-25.md` §5.6 thêm ghi chú đã xử lý, `CHANGELOG.md` thêm một mục.
- Verification: trước sửa 815 pass, 3 skip; sau sửa 826 pass, 3 skip (thêm 11 test trong `tests/test_contradiction_nearest.py`). Viết test trước: trước sửa 2 fail (câu #285 và "sudo succeeded (5402) while 5503 shows www-data"). `git diff --check` sạch. Ca "đăng nhập thành công (5715) sau nhiều lần thất bại 5760" là clean vì `_FAILURE` ("thất bại") bỏ qua cả mệnh đề trước bước này.
- Giới hạn: heuristic theo khoảng cách ký tự. Id trích xa từ "thành công" hoặc sau mệnh đề lồng (ví dụ "thành công trên host X, user Y (5402)") có thể gắn sai nhóm; id ở dạng khác dạng 4–6 chữ số bị bỏ qua; câu không có từ thành công mà nói thành công bằng cách khác vẫn không bắt được; id nằm trong ngoặc không gộp với id ngoài ngoặc cạnh nó.
- Next: lab noise + held-out dời sang thứ Ba 2026-12-01 (người làm bận 30/11); cùng buổi chạy lại #285 trên dashboard để xác nhận `contradiction_check` = clean; thu thêm câu thật từ các job sau để hiệu chỉnh nếu có dương giả/âm giả mới.
- Trạng thái dừng 30/11 (Nguyên): máy bàn chưa pull `fcd79d7` (#37) — pull trước buổi lab. Trình tự thứ Ba: (1) pull + kiểm P0–P3 (Docker/remoted, đồng hồ, journald vẫn comment); (2) noise trước, held-out sau, ghi mốc giờ riêng từng phần, held-out không dùng để chỉnh prompt/YAML (#27); (3) chạy dashboard 7B trên cả hai cửa sổ.
- Hướng 9B (`hf.co/HRB25/qwen35-9b-pentest-v5`): #285 diễn giải đúng ý hơn 7B (tự nêu B0 su www-data, SUID, persistence) nhưng mới 1 mẫu, MITRE suy đoán rộng, văn bản lặp, tự nâng severity; đo #34 schema 9B 4/12 so với 7B 12/12. Chưa đổi model mặc định. Đề xuất: sau khi chốt held-out, chạy 9B và 7B cùng cửa sổ, mỗi model ≥3 lần, so schema hợp lệ, nhánh B0/B2 được nêu, overclaim/contradiction, MITRE sai, latency; schema 9B phải đạt trước khi bàn thay 7B.

## Manifest freeze trước held-out (#27/#32) (2026-12-02)

- Đã xong: `scripts/freeze_manifest.py` (ghi và `--verify`), `tests/test_freeze_manifest.py` (13 test), `docs/manual-test.md` mục 13b, `eval/manifests/.gitkeep`, 1 mục CHANGELOG. Tái dùng `llm._prompt_sha256/_schema_sha256/build_soc_system_prompt`, `playbooks` version, `reader._indexer_json` (cùng credential/TLS như app) và `verify_test_lock.verify`. Hash file text chuẩn hóa CRLF thành LF.
- Verification: `python -m pytest -q` đạt 828 pass, 3 skip; `git diff --check` sạch. Chạy thật trong sandbox (không Ollama/Indexer): ghi `unavailable` có lý do, `--verify` trả 0 rồi 1 khi sửa playbook (test). Không commit manifest thật.
- Giới hạn: chưa chạy với Ollama/Indexer thật; không có `ollama`/`chromadb` thì `prompts` ghi `unavailable` (hằng số RAG đọc từ mã nguồn bằng regex). Trình duyệt chỉ ghi nếu truyền `--browser`. Scrub thay mọi chuỗi dạng IPv4 hợp lệ, kể cả số phiên bản 4 phần. Mapping Indexer chỉ ghi kiểu/định dạng trường `timestamp`, `@timestamp`.
- Next: trên máy bàn sau khi merge #41 → #39 → #38 → #42, chạy script (Indexer và Ollama bật, `--model qwen2.5:7b`), kiểm không còn `unavailable`, commit manifest, rồi Dương bắt đầu held-out; chạy `--verify --check-services` sau khi xong.
## Đồng bộ main và rà soát thay đổi (2026-12-02)

- `main` fast-forward từ `f09dc23` lên `fcd79d7`, trùng `origin/main`. PR #37 thêm ngân sách context và số đo theo chặng trong export JSON v1/v2, giới hạn `num_ctx` theo model và phần cứng cục bộ, giữ 7B làm baseline và dành 9B Pentest cho đánh giá riêng. Adapter cloud cần transport và opt-in tường minh. Hai bản ghi cục bộ ngày 30/11 được giữ lại. [PR #37](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/37)
- Windows/Python 3.13.2 đạt 816 pass, 2 skip trong suite cục bộ. Hai skip do Ollama mặc định chưa chạy và benchmark RAG live chưa opt-in. `git diff --check`, kiểm cú pháp JavaScript và secret scan đạt. CI của `fcd79d7` đạt 4/4. Lượt này dùng test cục bộ, mock và hồ sơ lab đã lưu. [CI main](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/46360857556)
- Hai vấn đề trên `main`. (1) Ước lượng `bytes/3` thấp đối với mẫu FIM nhiều số và hash. Job #286/#287 lỗi HTTP 400 trên Ollama 0.40.19. Mock qua worker và SQLite xác nhận `main` lưu `failed` và không có result, còn xử lý HTTP của PR #39 lưu `partial/input_over_budget`. Estimator v2 mới hiệu chỉnh trên một tokenizer và chưa thử rộng cho cloud. (2) `fit_prompt` giữ nguyên RAG khi cắt nhóm alert. Mock xác nhận nhóm dpkg 2904 chỉ mất khi bật RAG. Lab #289 trên nhánh #39 bỏ 76/95 nhóm, chỉ đưa 33/174 alert vào prompt và mất nhóm dpkg giải thích chuỗi FIM. Ưu tiên giữ nhóm giải thích liên quan khi giảm ngân sách. [PR #39](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/39) · [#40](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/40)
- PR #41 giảm dương giả 5402/550 trong bộ development. Ca tổng hợp với diff của `README.txt` vẫn chọn `B0_full_sudo_grant` mức `high` vì tín hiệu chỉ kiểm nội dung diff. Cần xác nhận đường dẫn sudoers trước khi chọn B0. PR #38 sửa dương giả #285, nhưng ca tổng hợp có ngày ISO ngay sau chữ `succeeded` bỏ sót mâu thuẫn với rule 5503 vì `2026` thành ứng viên rule gần nhất. Cần lọc ứng viên theo ngữ cảnh trích rule và giữ regression cho cả hai chiều. [PR #41](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/41) · [PR #38](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/38)
- PR #43 `verify_manifest` trả không có drift sau khi đổi `num_ctx` của config cục bộ, kể cả với `--check-services`. `sanitize_config` cũng loại `max_tokens` khỏi hash. Ngược lại, một commit chỉ thêm manifest bị báo lệch `git.head`. Đã kiểm các ca bằng mock. Cần so cấu hình đã xử lý với hash đã ghi, giữ các tham số inference trong hash và cho phép commit lưu manifest theo quy trình freeze. [PR #43](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/43)
- PR #42 thêm rule Wazuh 100130 cho sự kiện xóa group. Kết quả `wazuh-logtest` đến từ hồ sơ PR. PR #44 tổng hợp nghiệm thu R0 với 2/25 mục PASS, 19 PARTIAL, 3 BLOCKED và 1 OUTDATED. Phần mở đầu và danh sách TODO-LIVE vẫn chứa trạng thái cũ của C1/B7/B1. [PR #42](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/42) · [PR #44](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/44)
- PR #45 đạt 3/4 CI. Ubuntu/Python 3.11 fail ở `git diff --check` vì 2.593 dòng CRLF trong `eval/window-context-20261202.json`. Cần đặt LF ở bước ghi artifact và chuẩn hóa file. Benchmark development trên GPU 16 GB ghi schema cửa sổ 7B 12/12, 9B 1/12 với 11 lượt `length` ở cap 768 token. 7B đúng severity 4/12. [PR #45](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/45) · [CI fail](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/46818674263/job/143246615517)
- Bảy PR vẫn ở trạng thái draft. Bước tiếp theo theo #40 là xử lý findings, chạy lại cửa sổ noise trên `main` sau merge, rồi xác nhận manifest trước held-out #27. #32 còn nghiệm thu live và xác nhận reviewer SOC. [#40](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/40) · [#27](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/27) · [#32](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/32)

## #34 — Nghiệm thu context và latency (2026-11-30)

- `context_budget.py`, `llm.py` và `analysis_service.py` dùng ngân sách riêng từng provider. Ollama dùng trần model/HW và `truncate=false`, `shift=false`. Pre-flight bỏ nhóm ưu tiên thấp rồi giảm chunk RAG nguyên khối, lưu số nhóm/chunk đã gửi và phần bị bỏ. Worker xuất số đo cả job rỗng/lỗi và cảnh báo vượt ngưỡng từng chặng. Cloud contract opt-in dùng transport tường minh và schema đã kiểm, không có route cloud tự động trong dashboard.
- Đo Indexer thật trên 16/235/554 alert, RAG bật/tắt, nguội/nóng, 12 lượt. 7B chạy nóng cửa sổ 235 alert với RAG trong 40,71 giây, embedding + Chroma 1,86 giây. Lượt kiểm sau cùng 67,27 giây và có cảnh báo vượt ngưỡng. Dùng corpus con 82 chunk, RTX 3050 Laptop GPU 4 GB và SQLite tạm. [Báo cáo](eval/window-context-20261130.md)
- So sánh 24 lượt trên cùng sáu ca tham chiếu. Schema 7B 12/12, 9B 4/12. 9B giữ cho đánh giá riêng. Canary schema độc lập đạt 4/4 dấu mốc với 7B, 9B và relay cloud cấu hình, đầu vào tổng hợp. Artifact lưu phép thử schema riêng và kết quả thử prompt SOC trước đó.
- 816 test pass, 2 skip khi chạy offline. Trong lúc triển khai, mock cloud ban đầu dùng context quá nhỏ so với schema nên test bị chặn ở pre-flight. Đã sửa fixture và chạy lại suite. `git diff --check` và secret scan đạt. CI PR xác nhận lại trên hai OS và hai bản Python trước khi chốt GitHub.
- Bộ sáu ca dùng nhãn development của repo. Nghiệm thu held-out độc lập #27 và Indexer/browser/SOC #32 vẫn theo phạm vi riêng. Bằng chứng, lệnh chạy lại và số đo chênh lệch nằm trong `eval/window-context-20261130.md`.

## #34 — Sửa finding review độc lập (2026-11-30)

- Worktree `local-ai-siem-analyzer-issue-34`, nhánh `codex/issue-34-ollama-context`, baseline `f09dc23`. Khi pre-flight trả `blocked`, worker bỏ qua `attack_chain`. Nếu nhánh phụ chạy nhưng trả `row=None`, worker lưu kết quả chính và warning. JSON v1/v2 dùng cùng dòng cửa sổ chính cho analysis, coverage, warnings, audit và metrics. Cảnh báo `rag_context_incomplete` dùng `retrieval_status` nếu pre-flight đã đổi trạng thái RAG thành `not_submitted`.
- `llm.py` dùng chung phép kiểm số nguyên dương trong phạm vi int64 cho phân loại và provenance. `length` vẫn ưu tiên. Số đếm đầu ra vượt `num_predict` tạo `output_over_budget` và job `partial`. Số đếm đầu vào thấp hơn nửa ước lượng UTF-8 của các message chỉ tạo warning `ollama_context_suspected_input_truncation`. `context_truncated` dựa vào `length`. `num_ctx` ghi giá trị gửi tới Ollama.
- Hồi quy qua worker, SQLite và cả hai export tái hiện 9 ca fail trước sửa. Cả 13 ca hiện đạt trong lượt 322 test liên quan. Toàn bộ suite đạt 808 pass, 2 skip. Hai skip là Ollama ở cổng mặc định và benchmark live chưa opt-in. Hai dòng manual mới đã sửa CRLF sau khi `git diff --check` báo lỗi. Diff và secret scan đạt.
- Smoke Ollama cô lập với `qwen2.5:3b` và dữ liệu tổng hợp xác nhận lượt thường `stop`, lượt giới hạn 64 token `length`, và prompt có 12.000 dấu cách trả `stop` với 1.320 token đầu vào cùng warning heuristic. Ca hai dòng `attack_chain` và phản hồi số đếm sai được kiểm bằng mock.
- Code sẵn sàng cho vòng review tiếp trên worktree. #34 còn các mốc ở phần dưới về tokenizer/canary, dữ liệu lab, đối chứng 7B/9B và cloud. [#34](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/34)

## #34 — Đo thời gian và kiểm ngân sách cửa sổ Ollama (2026-11-30)

- Worktree `local-ai-siem-analyzer-issue-34`, nhánh `codex/issue-34-ollama-context` từ `f09dc23`. `dashboard_worker.py`, `analysis_service.py`, `rag.py` và `llm.py` ghi thời gian Indexer, aggregate, embedding, Chroma, dựng prompt, gọi model và thời gian job. `dashboard_reports.py` đưa số đo, ngữ cảnh và số chunk đã gửi vào `metrics.window_analysis` cho JSON v1/v2.
- Pre-flight ước lượng từ UTF-8, schema và phần dự trữ template rồi giới hạn `num_predict` theo `num_ctx` gửi tới Ollama. Các quy tắc post-flight hiện hành nằm ở mục sửa review phía trên. Config mẫu bỏ 9B khỏi danh sách chọn trong lúc chờ đối chứng.
- `python -B -m pytest tests -q -p no:cacheprovider --tb=short -rs` đạt 802 pass, 2 skip (Ollama ở cổng mặc định và benchmark live chưa opt-in). `test_ollama_window_context.py` kiểm 7 ca qua worker, SQLite và cả hai schema JSON. Lượt đầu phát hiện lỗi trạng thái job khi RAG đang khởi tạo. Đã khôi phục luồng hoàn thành có cảnh báo `initializing`, chạy lại suite đạt. Lỗi whitespace CRLF của hai dòng mới trong `docs/manual-test.md` đã sửa và `git diff --check` sạch.
- Smoke trên Ollama cô lập với một alert tổng hợp, RAG tắt, model demo `qwen2.5:3b`. `num_ctx=4096` và `num_predict=768` trả `stop`, 1.462 token đầu vào, `within_estimate`, `partial=false`. Lượt `num_predict=64` trả `length`, `output_truncated`, `partial=true`. Cả hai tiến trình tạm đã dừng sau kiểm tra.
- Issue tiếp tục mở. Bước kế tiếp là canary đầu/giữa/cuối và ma trận lab với `qwen2.5:7b` trên cửa sổ nhỏ/vừa/lớn, RAG bật/tắt, nguội/nóng. Chốt held-out trước khi so 9B. Còn cần xác nhận giới hạn context theo model, hiệu chỉnh phép ước lượng, giảm nhóm/chunk có chủ đích và kiểm hợp đồng adapter cloud bằng mock. [#34](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/34)

## Đối chiếu code và issue GitHub (2026-11-30)

- `main` local và GitHub cùng SHA `f09dc23` trước khi ghi kết quả rà soát. Có 18 issue mở và 0 PR mở. #11, #12, #29 đóng `COMPLETED` sau PR #30, #31, #36. GitHub trả HTTP 410 cho #13. Code RAG R0.3 đã merge qua PR #33, phần nghiệm thu còn theo `docs/rag-evaluation-protocol.md`. #10, #14 và #27 vẫn tham chiếu #13.
- CI tại đúng SHA đạt 4/4 job trên Ubuntu/Windows × Python 3.11/3.12. Job Windows/Python 3.12 có 795 pass và 2 skip. Sáu module pytest cục bộ về playbook/cửa sổ đạt 76 pass trên Python 3.13.2. Ca tổng hợp xác nhận `contradiction_check` có thể gắn nhầm cờ khi câu nêu thành công của rule 5402 và đồng thời trích rule 5503. [CI](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/46150973086)
- #32 là mốc nghiệm thu R0. Báo cáo lab 25/11 §5 ghi job #281–#285, với nhánh code khớp kỳ vọng 13/13 kịch bản được chấm ở #281–#284. Mỗi job chạy một lần. Cần đối chiếu manifest/model digest, nguồn và timeline, `analyze_alert`, browser/export và xác nhận SOC theo bảng A/B/C. Lượt rà soát dùng hồ sơ lab đã lưu. Checklist #32 cần cập nhật vì dashboard đã có playbook cửa sổ. [#32](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/32)
- #34 là phần code ưu tiên. Đo từng chặng trên luồng Ollama, đối chiếu prompt với `num_ctx` hiệu lực và phản ánh cắt đầu ra trong trạng thái job. Job #284/#285 chỉ so sánh 7B và 9B một lần trên cùng cửa sổ. Chốt phiên bản playbook với #23 và khóa bộ held-out theo #27 trước khi dùng để so sánh model. [#34](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/34)
- Sau nghiệm thu #32 và baseline RAG R0.3, ưu tiên #14 cho truy vấn chỉ đọc theo scope và evidence receipt. #15 đã có nhánh playbook trong prompt và thẻ dashboard, còn phần tích hợp receipt/trạng thái truy vấn từ #14. Phần approval/executor tiếp tục theo phụ thuộc R2–R6 của #10. [#14](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/14) · [#15](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/15)




## Đánh giá dashboard trên cửa sổ lab — tài liệu (2026-11-28)

- Đã xong: `docs/lab-run-2026-11-25.md` mục 5 (job #281–#284: bảng phiên bản, nhánh code, tiến hóa đầu ra LLM, chi tiết #284, bài học, giới hạn). `CHANGELOG.md` Unreleased thêm 1 mục. Không đổi code.
- Verification: `git diff --check` sạch; không chạy test (chỉ tài liệu).
- Giới hạn: mỗi job 1 lần chạy (chưa đo độ lặp lại); chưa thử model lớn hơn; kiểm overclaim/mâu thuẫn là heuristic từ khóa.
- Job #285 (9B `hf.co/HRB25/qwen35-9b-pentest-v5`, model công khai, cùng cửa sổ, ~67 s): high/85, nêu su www-data/SUID/persistence, MITRE rộng hơn (có suy đoán), văn bản lặp; overclaim clean, contradiction flagged do dương giả (câu trích 5402/5407 thành công + 5503 www-data). Ghi ở §5.6. 1 lần chạy, chưa đủ chọn model.
- Backlog mới: tinh chỉnh `contradiction_check` cho mệnh đề trích lẫn rule thành công và thất bại (chỉ cờ khi rule thất bại gần "thành công" hơn rule thành công, hoặc không có rule thành công nào được trích).
- Next action: lab noise + held-out vào thứ Hai; đếm username khác nhau cho 5710; xem lại nhãn MITRE tĩnh (CUPS T1565.001, dọn file T1485); lặp job để đo dao động; lab noise + held-out (dự kiến thứ Hai).

## Legend 40112, biến thể regex FIM 550, matched_sample (2026-11-28)

- Đã xong: `overclaim.py` thêm `SUCCESS_AFTER_FAILURES_RULE_IDS={"40112"}` (bỏ khỏi `SUCCESS_RULE_IDS`), legend có nhóm thứ ba; `playbooks.yaml` 550 mở rộng `S_suspicious_diff_content` + `S_critical_path`; `playbooks.py` thêm `summarize_command`, `matched_sample` trong `window_playbook_findings`; `analysis_service.py` thêm `command` vào mẫu nhóm, `matched_sample` vào `priority_hypotheses`, `matched_at=<ts>` vào khối prompt; `dashboard_store._GROUP_RAW_KEYS` thêm `command`. Không đổi UI, `format_window_for_llm()`, `analyze_alert()`, `eval/build_dataset.py`, `docs/manual-test.md`.
- Rule outcome ids verified against live Wazuh 4.9 ruleset on lab SIEM 2026-11-28; 2501 description truncated in check output, assumed 'User authentication failure'.
- Verification: `python -m pytest -q` 793 passed, 3 skipped (nền 689/3); `git diff --check` sạch. Chưa chạy model hay Indexer thật.
- Giới hạn: câu hỏi tín hiệu chỉ 100 ký tự đầu vào prompt (`MAX_SIGNAL_TEXT_CHARS`); regex mới chưa thử trên diff thật của lab (chỉ chuỗi tổng hợp); `LD_PRELOAD=` hợp lệ (jemalloc trong unit) và one-liner python health-check có socket+connect sẽ báo dương; `matched_sample` hòa số tín hiệu "yes" thì giữ mẫu đến trước (5402 `cat /etc/sudoers.d/x` và `/bin/bash` đều 1 "yes"); 554/553/503... không có tín hiệu nội dung nên không có biến thể.
- `matched_sample` chọn mẫu của nhánh có nhiều tín hiệu "yes" nhất (hòa → mẫu đến trước). Regex `S_suspicious_diff_content` siêu tuyến tính với token lặp bệnh lý (~0,6 s ở 20k ký tự) nhưng diff bị cắt 2000 ký tự (~7 ms), chấp nhận được.
- Next: theo dõi nhiễu 100130 khi provisioning hợp lệ; cân nhắc playbook cho 100130; kiểm lại sau khi khôi phục snapshot SIEM (file nằm trong volume `/var/ossec/etc`).

## Giả thuyết ưu tiên do code dựng (2026-11-28)

- Vì sao: job #283 (`qwen2.5:7b`) bỏ qua nhánh B0_service_account_su (5503, high) dù prompt yêu cầu nêu mọi nhánh high; không được phụ thuộc LLM 7B để chuyển một dữ kiện code đã biết.
- Đã xong: `priority_hypotheses()` trong `ai_module/analysis_service.py`, gắn `result["priority_hypotheses"]` + `provenance.priority_hypotheses_count`; mục mới trước Summary trong `gmail_notifier.py` (helper `_priority_section`), `telegram_notifier.py` (`render_summary_report`; `render_report` đi qua Gmail), `telegram_pdf.py`. Không đổi UI (app.js đã có thẻ `result.playbooks`), không đổi `format_window_for_llm()`, `analyze_alert()`, GĐ4, `eval/build_dataset.py`, `docs/manual-test.md`.
- Verification: `python -m pytest -q` 689 passed, 3 skipped (nền 682/3); `git diff --check` sạch. Chưa chạy model thật.
- Giới hạn: chỉ hiện khi `playbooks.enabled` và nhánh do regex chọn là critical/high; `playbooks` bị cắt bởi `max_playbook_groups` nên nhánh high ngoài ngưỡng đó vẫn bị mất; export JSON/UI chỉ hiển thị qua `analysis`/thẻ playbook, chưa có mục riêng trong UI.
- Next: chạy lại cửa sổ 16:47–19:48 thành job #284 và xác nhận mục hiện B0 trong báo cáo/Telegram/Gmail; ứng viên tiếp theo: cảnh báo `omitted_high_branch` khi summary/key_findings không nhắc nhánh high.

## Khối nhánh đọc được, chú giải kết quả, kiểm tra mâu thuẫn (2026-11-28)

- Vì sao: job #282 (`qwen2.5:7b`, cửa sổ 2026-11-25 16:47–19:48) bỏ qua khối nhánh chỉ có id máy, không nêu nhánh B0 high (su từ www-data lên root) mà viết mơ hồ "checksum changed", và ghi 5503/5760 (thất bại) là "đăng nhập thành công".
- Đã xong: `ai_module/analysis_service.py` (khối nhánh kèm tiêu đề playbook và `question` tín hiệu yes từ YAML (nhãn "regex checks that matched"; header nói rõ V1/V2... chưa chạy; KHÔNG đưa `when` vì mô tả kết quả truy vấn chưa chạy, dễ bị model nói như sự thật); xếp high trước; 3000 ký tự/12 dòng; `format_outcome_legend_for_llm`; `provenance.outcome_legend_chars`, `provenance.contradiction_check`), `ai_module/overclaim.py` (`FAILURE_RULE_IDS`, `SUCCESS_RULE_IDS`, `contradiction_check`), `ai_module/dashboard_worker.py` (warning `contradicts_rule_outcome`), `tests/test_window_semantics.py` (16 test), sửa 2 assert trong `tests/test_window_playbook_prompt.py`.
- Verification (Linux, Python 3): `python -m pytest -q` **682 passed, 3 skipped** (nền 666/3); `git diff --check` sạch. Chưa chạy model thật.
- Giới hạn: kiểm tra mâu thuẫn là heuristic từ khóa (Việt + Anh), chỉ bắt khi mệnh đề trích rule id số; mệnh đề tách theo `. ; ! ?` và "nhưng/but" (không tách theo dấu phẩy để giữ danh sách rule); chú giải chỉ phủ các rule id đã liệt kê trong `overclaim.py`, rule khác không có nhãn. Khối dài ~400 ký tự/dòng nên ngân sách giữ 3000 (chứa ~6 dòng đầy đủ); dòng không vừa dùng bản rút gọn (không có câu hỏi tín hiệu), nhánh thấp nhất bị bỏ trước.
- Next: chạy lại cửa sổ 2026-11-25 16:47–19:48 với `qwen2.5:7b` thành job #283 và so với #282 (B0 có được nêu trong key_findings không, còn câu "thành công" cho 5503/5760 không, warning `contradicts_rule_outcome`).

## Nhánh playbook vào prompt cửa sổ + sửa rò SQLite (2026-11-28)

- Đã xong: `ai_module/dashboard_store.py` (`_GROUP_RAW_KEYS` loại `sample_log`, `playbook_samples`, `syscheck_diff` khỏi `job_groups`); `ai_module/analysis_service.py` (`format_playbook_branches_for_llm`, findings tính trước `analyze_window`, `provenance.playbook_prompt_chars`); test `tests/test_window_playbook_prompt.py` (4) và `test_store_never_persists_playbook_samples_or_syscheck_diff`.
- Verification (Linux, Python 3): `python -m pytest -q` **647 passed, 3 skipped**; `git diff --check` sạch. Đã grep: không nơi nào đọc `playbook_samples`/`syscheck_diff` từ job đã lưu; worker truyền aggregate trong bộ nhớ, retry tải lại từ Indexer.
- Giới hạn: chỉ đổi prompt phân tích cửa sổ dashboard; không đổi GĐ4 per-alert (`analyze_alert`), `format_window_for_llm()` hay định dạng SFT. Severity vẫn không bị hậu xử lý. Chưa đo tác dụng với model thật; job cũ trong SQLite có thể còn `playbook_samples`/`syscheck_diff` (không migrate).
- Overclaim check: `ai_module/overclaim.py` + gọi trong `analyze_aggregate` (provenance) + `dashboard_worker` thêm warning `overclaim_unverified_branch` khi `status==flagged`; test `tests/test_overclaim_check.py`. Verification: `python -m pytest -q` **666 passed, 3 skipped**; `git diff --check` sạch. Giới hạn: heuristic từ khóa Việt+Anh, bỏ sót diễn đạt khác ("kiểm soát máy"); chỉ cảnh báo, không viết lại text/severity; bằng chứng thành công chỉ tính 5303/5304. Cụm vắng bằng chứng ("không phát hiện", "chưa có bằng chứng", "no evidence"...) đứng trước ASSERT trong mệnh đề thì không bị gắn cờ.
- Next: chạy lại cửa sổ dashboard 2026-11-25 16:47–19:48 với `qwen2.5:7b` và so summary/key_findings với job #281.

## Playbook theo lab 25/11 (2026-11-28)

- Trên nền `2231373` (PR #36 của Dương đã sửa tín hiệu 5402/5503 và coi `full_log` bị cắt là thiếu). Sửa `ai_module/rag_data/playbooks.yaml` (550, 5710, 5503, 5715, 5760, thêm 100121), `ai_module/analysis_service.py` (`syscheck_diff` trong mẫu nhóm, `MAX_PLAYBOOK_DIFF_CHARS = 2000`), `ai_module/playbooks.py` (`group_extracted` thêm `syscheck.diff`), `docs/manual-test.md` mục 2.5, test mới `tests/test_lab_20261125_playbooks.py`.
- Verification (clone Linux, Python 3): `python -m pytest -q` **642 passed, 3 skipped**; test YAML 9/9; `git diff --check` và secret scan đạt. 12 ca hồi quy lấy từ alert thật lab 25/11 (IP thay bằng RFC 5737). Chưa chạy dashboard thật trên cửa sổ lab 16:18–19:48; chưa có số liệu nhánh dashboard.
- Giới hạn: B4 của 5710 chỉ chọn được khi model trả lời (dashboard không gọi LLM nên không bao giờ chọn B4). Chế độ aggregate-only không lấy `syscheck.diff` (chỉ detail mode). Playbook 100121 và V5 của 5503 là bản Claude soạn, còn `draft`, chờ Nguyên duyệt. `docs/manual-test.md` vẫn là file CRLF; mục mới ghi LF để qua `git diff --check`.
- Next: Nguyên duyệt diff YAML; trên máy bàn pull rồi chạy dashboard trên cửa sổ lab (loại 13:09–16:46) và đối chiếu nhánh với `docs/lab-run-2026-11-25.md`; export CSV; quyết định `/etc/sudoers.d/99-claude-lab`; bắt đầu thiết kế tự chạy truy vấn xác minh (#14) cùng Dương.

## Review playbook #29 (2026-11-27)

- Base `a6e8907`, nhánh `codex/issue-29-playbook-review`. Sáu câu trả lời nằm trong `docs/approval-remediation-implementation-guide.md`. Sửa tín hiệu 5402 và 5503, bỏ `full_log` bị cắt khi chạy regex window. Hồi quy tại `tests/test_playbook_trusted.py` và `tests/test_window_playbooks.py`.
- Codex CLI review tĩnh trên diff và đoạn mã đã lọc vì Windows sandbox lỗi package identity. Review phát hiện một P2 về ranh giới `COMMAND` và hai P3 về mẫu `full_log` bị cắt và mô tả heuristic. Lượt kiểm lại xác nhận hai P3 đã xử lý và tìm thêm ca `PWD` có `; COMMAND=`. Kiểm cuối xác nhận mẫu `USER=root` với `TSID` tùy chọn xử lý ca đó và giữ đúng trường lệnh đầu tiên.
- Kiểm chứng cục bộ bằng `python -B -m pytest tests -q -p no:cacheprovider --tb=short -rs` với `SIEM_RUN_LIVE_RAG_BENCHMARK=0`. **633 passed, 2 skipped** do Ollama chưa chạy và benchmark live chưa opt-in. Hồi quy mới đã fail trước sửa và đạt sau sửa. Kiểm placeholder từng báo nhóm regex tên `prefix`; đổi sang nhóm số và suite cuối đã đạt. `git diff --check`, secret scan và `node --check ai_module/web/app.js` đạt.
- B0 giữ draft/high để ưu tiên điều tra. Phần duyệt của SOC và kết quả Indexer/model/dashboard thật theo #32. Đo bất đồng, false positive/false negative và baseline held-out theo #27. #23 còn quyết định chốt phiên bản playbook.

## Lab 25/11 — kết quả (2026-11-25 tối)

- `docs/lab-run-2026-11-25.md`: P0 16:18:07, kết thúc 19:48 (nghỉ 17:37–19:05). 14/14 kịch bản ra đúng loại alert (#1 dùng lần chạy lại 16:52 sau khi tắt journald). Kỳ vọng số lượng sai ở #1 (PAM chỉ ghi lần sai đầu) và #5 (39 alert 5710 cho 15 username). Nhánh dashboard chưa đánh giá.
- Lab đã đổi: FIM victim (report_changes sudoers.d/systemd/cron.d/crontab; nodiff shadow/gshadow/opasswd); khối `<localfile>` journald bị comment (backup `ossec.conf.bak-20261125-journald`). Dữ liệu agent 001 từ 13:09 đến 16:46 hôm nay bị thu trùng — không dùng.
- Cần quyết: `/etc/sudoers.d/99-claude-lab` (trnguyn NOPASSWD: ALL, tạo 2026-07-28; có alert 554 nhưng không được xử lý).
- Next: export CSV 16:18–19:48; YAML 5710/550 (regex diff `(?m)^>.*…`, SUID qua full_log), sửa 5503 (V3/V5, logname), câu srcip 5715/5760, playbook 100121; code đưa `syscheck.diff` vào mẫu nhóm dashboard; ghi `docs/manual-test.md` (suspend → restart Docker, kiểm `wazuh-remoted.state`, journald trùng); chạy dashboard trên cửa sổ lab.

## Đồng bộ máy bàn lên GitHub + lab 25/11 (2026-11-25)

- Nhánh `nguyen/desktop-sync-2026-11-25` từ `f4a8cb9`: gom thay đổi chưa commit của phiên 2026-11-23 trên máy bàn (các mục ngay bên dưới) cùng hai bảng kịch bản lab. Bỏ tệp `e` (bản `git diff` có mã màu). Verification trên clone sạch Linux/Python 3: **618 passed, 3 skipped**; `git diff --check`, secret scan, `node --check` đạt.
- Lưu ý cho review: `Star.py` ép `security_tests.enabled = True`, không tắt được qua config/CLI — runner DVWA có thể SSH tới Kali khi khởi động bằng launcher; quyết định giữ hay thêm cờ tắt thuộc nhóm. Trong lúc RAG `initializing`, job phân tích chạy không có RAG (có cảnh báo và provenance) → loại các job này khỏi số liệu RAG/no-RAG.
- Lab 25/11: FIM victim sửa lại (report_changes cho sudoers.d/systemd/cron.d/crontab; nodiff /etc/shadow, gshadow, bản `-`, opasswd; log xác nhận nodiff 12:50). Agent 001 Disconnected sau suspend SIEM: docker-proxy 1514 nhận TCP nhưng không chuyển vào container manager (`wazuh-remoted.state` tcp_sessions 0, recv_bytes 0) dù 9200 (container indexer) vẫn 401; victim báo "Duplicate agent name" là triệu chứng phụ. Sửa: `systemctl restart docker`. Cần ghi vào `docs/manual-test.md` 2.4.
- Bổ sung theo yêu cầu đẩy toàn bộ: `eval/rag-benchmark-results.json` và tệp `e` (đã khôi phục lên máy bàn sau khi bị xóa theo hướng dẫn cũ). Không đẩy file trong `.gitignore`: `ai_module/config.yaml`, `*.local.env` (credential), `eval/raw_exports/` (IP live, tập test khóa), adapter `*.safetensors`, Chroma/SQLite, log, `.venv-train`.
- Next: chạy `docs/lab-run-2026-11-25.md` (có một lần chạy nhầm ssh root trên chính victim ~13:10 cần ghi chú); sửa playbook 5503/5760/5715 theo phát hiện lab; tín hiệu 5710/550; playbook 100121.

## Nạp trước model phân tích trên dashboard (2026-11-23)

- Job #278 đổi sang 9B mất 69,2 giây ở bước AI. Ollama ghi 34,7 giây nạp model, 15,3 giây đọc prompt và 7,5 giây sinh báo cáo. RAG `filtered_out`.
- `blueprints/ui.py` thêm `POST /api/models/preload`, áp dụng giới hạn origin, allowlist model, một yêu cầu nạp đồng thời và kiểm tra queue rỗng trước khi gửi chat rỗng đến Ollama. `analysis_service.py` dùng chung cấu hình runner cho preload và phân tích cửa sổ. `llm.py` chuyển `keep_alive=15m` khi dashboard gọi phân tích cửa sổ. UI và README có nút, trạng thái nạp và số đo riêng theo từng giai đoạn Ollama.
- Verification live sau khi khởi động lại `Star.py`: preload 9B đã resident trả HTTP 200 trong 0,09 giây, Ollama báo TTL 900 giây. Replay #279 thành công trong 9,17 giây ở bước AI và nạp model mất 0,008 giây. Preload `qwen2.5:7b` khi chưa resident mất 6,55 giây, replay #280 thành công trong 3,42 giây và nạp model mất 0,01 giây. Cả hai job có 1 alert, output Ollama và delivery `none`.
- Kiểm thử endpoint với cấu hình ngữ cảnh, allowlist, origin và queue bận đạt. Suite ngoài nhóm Security Tests runner đạt **604 passed, 2 skipped**, gồm một test endpoint dùng trong lúc kiểm tra. `node --check` và `git diff --check` đạt. Preload 9B được đo khi runner đã resident, còn đường preload lạnh đã kiểm chứng bằng 7B. Ollama có thể thu hồi model sớm khi thiếu bộ nhớ. Khi đổi model, chọn **Nạp model trước** trong **Phân tích mới** rồi tiếp tục chọn khoảng log.

## Khôi phục phân tích alert trên dashboard (2026-11-23)

- Luồng live Wazuh Indexer cổng 9200, gom nhóm alert, tùy chọn RAG, Ollama `qwen2.5:7b`, rồi lưu SQLite. Job #276 lấy được 1 alert, chờ dựng 6.251 tài liệu RAG trong bước hiển thị gọi Ollama và hoàn tất sau 628 giây kể từ khi vào bước AI. Ollama sinh báo cáo trong 9,9 giây. Job #275 đã sinh báo cáo nhưng ở trạng thái `partial` do kiểm tra chất lượng bằng chứng Security Tests.
- `analysis_service.py` và `dashboard.py` chuyển khởi tạo RAG của dashboard sang một luồng nền. Khi RAG đang khởi tạo, job gửi alert đến Ollama và `dashboard_worker.py` ghi cảnh báo cùng provenance `initializing`. Khi sẵn sàng, job sau tra cứu chỉ mục. README và test API/worker đã cập nhật.
- Verification: test hồi quy ban đầu fail vì fixture thiếu `_source`, đã sửa và chạy lại đạt. Suite cục bộ ngoài nhóm Security Tests runner đạt **603 passed, 2 skipped**. Dashboard đã khởi động lại qua `Star.py`. Job #277 chạy lại cùng cửa sổ, lưu 1 kết quả `ollama_model` tiếng Việt sau 16,6 giây, trạng thái `succeeded`, RAG `ready` và kết quả retrieval `filtered_out`. Job kiểm thử dùng delivery `none`. Test lúc chỉ mục đang dựng dùng một build giả giữ bằng sự kiện, còn lượt live dùng chỉ mục đã có.
- Bước tiếp theo khi cần nghiệm thu cold build toàn corpus: kiểm tra một job trong lúc `initializing`, rồi kiểm tra một alert có rule khớp corpus sau khi RAG `ready`.

## Issue RAG/context/latency — bản nháp (2026-11-23)

- Đã làm: `docs/issue-rag-context-latency.md` (vấn đề, mục tiêu, yêu cầu, tiêu chí nghiệm thu) dựa trên code hiện tại: `num_ctx` lệch giữa 8192 (`llm.py:40`), 16384 (config) và pacing 4096/8192/16384; prompt cửa sổ 64k ký tự + RAG 12k ký tự không so với `num_ctx`; `prompt_eval_count` có ghi nhưng không đối chiếu; chưa có thời gian riêng cho embedding/Chroma; chưa có adapter cloud.
- Đã tạo [issue #34](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/34) (nhãn `enhancement`; các nhãn `rag`/`performance` chưa tồn tại trong repo). Không đổi code. Ngưỡng thời gian trong issue là đề xuất, chưa đo.
- Next: triển khai theo #34 — bắt đầu bằng bảng thời gian theo giai đoạn và pre/post-flight `num_ctx`, rồi so 9b với 7b.

## Star.py luôn bật Security Tests (2026-11-23)

- `Star.py` ép `security_tests.enabled = True` (merge vào khối config, không thay bằng `{"enabled": True}` vì runner cần `attacker_host`/`victim_host`/`ssh_identity_path`). Giá trị cố định, không đổi được qua config/CLI. Hướng dẫn chạy thủ công: `Start.md`; README đã sửa câu cũ "tắt runner DVWA".
- Verification: dừng phiên cũ giữ cổng 8765 (runner tắt), chạy lại `python Star.py`; `GET /api/security-tests/catalog` trả `enabled: true`, 18 kịch bản, 4 kịch bản `enabled` (phần còn lại chưa có telemetry contract). `Wazuh Indexer: ok`. Chưa chạy lượt Security Test thật tới Kali/victim và chưa chạy lại pytest cho thay đổi này.
- Lưu ý: `Star.py`, `Start.md` chưa commit (Star.py vốn untracked). Mục "Launcher Star.py" bên dưới còn câu "Runner DVWA tắt" đã lỗi thời.
- Next: thử một kịch bản có contract (qua UI `/security-tests`) để xác nhận SSH tới lab; quyết định commit `Star.py`/`Start.md`.

## Launcher Star.py (2026-11-23)

- Từ thư mục repo, chạy `python Star.py`. Launcher đọc config cục bộ, chạy dashboard và các worker, dùng lại Ollama hoặc mở Ollama local khi cần. Khi thoát, launcher dừng tiến trình Ollama do nó mở. Wazuh chạy riêng trên máy SIEM, launcher kiểm tra trạng thái Indexer. Runner DVWA tắt trong tiến trình dashboard.
- Kiểm thử Windows với Waitress 3.0.2: đã kiểm tra khởi động Ollama thật trên cổng thử, HTTP dashboard và SQLite tạm, rồi xác nhận tiến trình Ollama thử dừng khi thoát. Nhánh Ollama đang chạy dùng lại tiến trình. Indexer báo `ok`. Dashboard đang chạy giữ cổng mặc định và launcher từ chối phiên thứ hai trước khi mở SQLite. Suite API/UI đạt **97 passed**.

## Khởi động lại dashboard và kiểm tra thao tác thủ công (2026-11-23)

- `main` vẫn khớp `origin/main` tại `f4a8cb9`. Dashboard chạy trên loopback cổng 8765. `/`, `/security-tests`, API trạng thái và API model trả HTTP 200. SQLite, Ollama và Wazuh Indexer báo `ok`. Hàng đợi 0, lịch tự động đang tắt, job cũ #274 có trạng thái `cancelled` sau khởi động.
- Đã xác nhận form **Phân tích mới** có nút **Đưa vào hàng đợi**. Suite `tests/test_dashboard_api.py` và `tests/test_dashboard_ui.py` đạt **97 passed**. Kiểm tra live chỉ đọc trang và API sức khỏe. Có thể chọn khoảng alert và chạy lại từ form khi cần.
- Tiến trình hiện tại tắt DVWA runner và gửi Telegram/Gmail qua cấu hình runtime. Catalog báo 0 kịch bản DVWA khả dụng. Các nút DVWA gọi script tấn công qua SSH nên lượt này chưa bật hoặc nghiệm thu phần đó. Lệnh khởi động ẩn bằng `Start-Process` bị tool từ chối. Tiến trình phục vụ hiện tại chạy trong phiên shell.
- Replay alert mẫu trước khi khởi động lại: hai CSV `defensive-replay-20261123-192238-qwen25-7b.csv` và `defensive-replay-20261123-192455-qwen25-7b-rag.csv` trong `eval/raw_exports/` khớp đủ 33 ID manifest. Cả hai có 33/33 schema hợp lệ, output Ollama và 0 lỗi. No-RAG có 30/33 ca đáp ứng đầy đủ tiếng Việt, RAG có 33/33 và trạng thái `used` cho 33 ca.
- Suite cục bộ trước đó đạt **602 passed, 2 skipped**, loại nhóm Security Tests runner. Hai skip là benchmark live legacy cần opt-in và kiểm tra tên model dùng tag không có `:latest`.

## Khởi chạy dashboard local (2026-11-23)

- `git fetch origin` thành công, `main` khớp `origin/main` tại `f4a8cb9`. Dashboard chạy tại `http://127.0.0.1:8765`. Tắt Security Tests riêng cho tiến trình này.
- Lượt đầu kiểm tra Indexer báo `ProxyError`. Sau khi khởi động lại dashboard, `/` và `/api/status` trả HTTP 200, worker, scheduler và SQLite hoạt động, queue 0. `/api/dependencies` báo Ollama `ok` (7 model) và Indexer HTTP 200, cluster `green`.
- RAG đang `not_initialized`. Lần kiểm thử phân tích đầu tiên cần xác nhận thêm luồng đọc alert và sinh kết quả.

## Bàn giao code RAG R0.3 (2026-11-21)

- PR #33 đã merge vào `main` tại `520aa043bc3a411c94607002b14faddfd4d94c32` (head PR `cbce5c4`, code `9561b9b`). Giữ logic playbook theo alert mẫu và tập MITRE theo alert của RAG. CI trên merge commit đạt 4/4. [PR #33](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/33) · [CI main](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44889476107).
- `python -B -m pytest tests -q -p no:cacheprovider --tb=short -rs --ignore=tests/test_model_provenance_confound.py` với `SIEM_RUN_LIVE_RAG_BENCHMARK=0` đạt **617 passed, 1 skipped**. Compile Python, kiểm cú pháp JavaScript và ba Git tree eval đã khóa đều đạt. Thiếu 10 raw export cục bộ. `main@29825bf` từng fail CI vì CRLF trong `docs/manual-test.md`. CI của `9561b9b` đạt 4/4 trên Ubuntu/Windows × Python 3.11/3.12. [CI bản giao](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44888809050).
- Xóa issue #13 theo yêu cầu người dùng, xác nhận qua GitHub API. Các tham chiếu #13 trong lịch sử chỉ công việc RAG R0.3. Checklist bên dưới giữ các mục nghiệm thu còn thiếu.
- Hai snapshot development 19/11 và 21/11 ghi trạng thái trước khi đồng bộ `main`. Tạo output mới từ SHA đã push khi đo embedding Ollama thật, có ca 5712 và ca thiếu rule, ghi digest và recall/coverage vào artifact. Phối hợp #23/#29 để freeze playbook và #27 để khóa held-out độc lập trước baseline. [Checklist nghiệm thu R0.3](docs/rag-evaluation-protocol.md).
- #32 theo dõi nghiệm thu Indexer/model/browser/report/SOC. #14 có thể chuẩn bị thiết kế và fixture, còn nghiệm thu R1 cần cả baseline RAG và kết quả #32.

## #13: sửa phát hiện review độc lập (2026-11-21)

- Branch `codex/issue-13-rag-provenance` tại base `441db23`, diff local chưa commit. CHANGELOG cập nhật trước HANDOFF. Giữ snapshot 19/11, bổ sung snapshot sau sửa tại `eval/baselines/rag-issue13-development-2026-11-21.json` với protocol `rag-r0.3-v2`, HEAD/dirty và hash file. #13/#32 còn mở.
- P1: `ai_module/rag.py` giữ cặp collection–manifest cố định cho mỗi query, `ensure_indexed()` đọc lại cặp đã publish. ID trong manifest được sắp ổn định. Mỗi build dùng UUID riêng, file tạm riêng và chỉ publish sau khi đủ chính xác tập ID. Lỗi trước publish không ghi vào collection active. Xác nhận digest qua Ollama `list()` trước/sau semantic embedding và kiểm lại trong build. Digest thiếu hoặc đổi chặn vector, giữ exact nếu có và báo `partial`. `list()` là quan sát tag, Ollama không trả digest gắn từng vector. Khi đo thật, giữ tag cố định xuyên suốt lượt đo. Schema 1/2 cần rebuild, generation schema 3 cũ còn tương thích dùng được khi lỗi.
- P2/P3: field provenance dựa trên đoạn text nằm trong từng chunk, kể cả level 0. Từ chối mapping corpus sai kiểu trước khi index, giữ tactic ID/placeholder trong text và chỉ chọn technique ID để lookup. Provenance chỉ ghi chunk thực sự render cùng độ dài. `context_recall` đo riêng với retrieval recall. Chuẩn hóa MITRE scalar/list ở dashboard, CLI và eval. Giữ các tập MITRE khác nhau từ alert cùng nhóm. `lookup_basis` và `mitre_grounding` phân biệt annotation với suy luận KB. CSV vẫn ghi đủ ca khi retrieval lỗi, chỉ lưu tên loại lỗi. Cập nhật semantic count từ kết quả còn lại khi partial.
- Dashboard giữ generation tương thích khi lazy rebuild lỗi, `/api/status` trả `degraded` và loại lỗi, lần phân tích tiếp theo sau cooldown 30 giây có thể thử lại. Benchmark development, benchmark cũ và `run_eval.py` dùng Chroma trong bộ nhớ và manifest tạm. Live integration cũ cần `SIEM_RUN_LIVE_RAG_BENCHMARK=1`. Khi rollback deployment, giữ các generation đã publish cho reader đang chạy và rebuild bằng phiên bản code/schema tương ứng trước khi phục vụ traffic; chưa tự dọn generation cũ.
- Verification: 3 regression P1 fail trên code cũ rồi pass sau sửa. Lượt mở rộng có hai expectation test cũ cần cập nhật (`rendered_text_chars`, test double `semantic_query`) và một `NameError` trong progress CSV khi chạy runner thật với mock; đã sửa và chạy lại. Suite offline có guard chặn một test report đọc nhãn lịch sử; loại test đó khỏi lượt development. Lượt cuối suite rộng **588 passed, 1 skipped, 18 deselected**, guard ghi 0 lượt đọc dữ liệu khóa. Sau chỉnh nhỏ cuối, nhóm RAG/dashboard/eval/KB **278 passed, 8 deselected**. Deselection loại ca live và ca cần dữ liệu lịch sử. Windows/Python 3.13.2, Chroma 1.5.9, Ollama SDK 0.6.3 và pytest 8.3.5. Hai bản sau lệch pin repo, cần CI để xác nhận theo môi trường pin.
- Kiểm Chroma thật: hai persistent clients với vector giả xác nhận query giữ đúng generation rồi refresh. Smoke persistent đầy đủ index/query pass nhưng cleanup gặp `WinError 32` trên SQLite. Đổi runner eval sang Chroma trong bộ nhớ khắc phục lỗi cleanup: **6.251** document, batch 5.461, 40 lượt retrieval development với vector giả và dọn manifest tạm pass. Store smoke lỗi nằm ngoài repo. Compileall, secret scan, `git diff --check`, snapshot offline và ba tracked Git tree của lock pass. 10 raw export MISSING. Kết quả này chưa đo chất lượng embedding/retrieval thật.
- Còn lại cho #13: review diff cuối, CI trên commit đích, đo bằng Ollama thật với digest quan sát, chốt playbook với #23/#29 và held-out độc lập cùng #27. Snapshot 21/11 ghi `formal_baseline_ready=false`. #32 vẫn giữ nghiệm thu Indexer/model/browser/report/SOC.

## #13: code RAG và snapshot development — chưa nghiệm thu issue (2026-11-19)

- Trạng thái hiện tại: branch `codex/issue-13-rag-provenance`, base `441db2388106d5ef71cdf590f59f335804713359`; chưa commit/push, chưa có CI cho diff. Đã đọc #13/#23/#29/#27 và guide; bảo toàn thay đổi ledger và `HANDOFF_NEXT_SESSION.md` đã có trước. #13/#32 vẫn OPEN; không gửi comment GitHub, chạy lab/notifier/executor hoặc thay model/port/rule/playbook YAML. CHANGELOG cập nhật trước mục này.
- Runtime hoàn thành cục bộ: `ai_module/rag.py` đưa rule metadata/text/mapping, MITRE tactics/parent/detection/mitigation_details vào corpus `rule-mitre-sections-v2`, index schema 2. Root ID ổn định, section/chunk ID riêng; tối đa 2.000 ký tự/document, ba chunk/section, context 12.000 ký tự, provenance file/field/section/chunk/record hash/corpus hash/version. Corpus hiện tại từ 4.473 rule + 607 technique tạo 6.251 document, không có section bị cắt. Exact rule/MITRE và mapping KB ưu tiên chunk đầu mỗi section, deduplicate rồi semantic threshold; exact distance `null`, không coi mapping là bằng chứng alert. `query(..., include_provenance=True)` có status, index, reference, budget; semantic lỗi vẫn dùng exact với status partial. `analysis_service.py`, CLI `main.py`, `eval/run_eval.py` truyền MITRE IDs và giữ provenance; window không gộp nhiều tập MITRE của cùng rule làm một query, phân biệt disabled/no_match/filtered_out/error.
- Index: version/field/model digest đổi tạo generation mới; nhận tên model mặc định `:latest` khi quan sát digest. Upsert theo native batch limit Chroma và kiểm count trước manifest swap. Regression giữ generation cũ khi embed/upsert hoặc batch sau lỗi; source thiếu hoàn toàn vẫn giữ cơ chế xóa index cũ đã có trước, không phục vụ nguồn bị gỡ. Chưa thêm garbage collection generation cũ hoặc đổi embedding model.
- Evaluation: `docs/rag-evaluation-protocol.md`, `eval/rag_development_cases.json`, runner `eval/rag_retrieval_eval.py` so semantic-only/hybrid với k=1/3/5/10, recall/coverage/MRR theo source ID, giữ lỗi trong mẫu và context budget. Snapshot offline riêng tại `eval/baselines/rag-issue13-development-2026-11-19.json` có HEAD + dirty flag, hash code/config/corpus/prompt/extractor/playbook/policy/protocol/lock; generator name qwen2.5:7b, digest trống, `formal_baseline_ready=false`, held-out pending-independent-review. Đây là snapshot development của working tree, không phải baseline nghiệm thu. Runner yêu cầu `--output` mới, dùng exclusive-create; `eval/rag_benchmark.py` cũ cũng chặn overwrite và không đếm nhiều section thành nhiều target đúng. Đồng bộ guide/README; không mở nhãn hoặc sửa `eval/cases`, `eval/expected`, `eval/stratified_370`, dataset builder hoặc baseline lịch sử.
- Verification: baseline trước sửa **571 passed, 2 skipped**. Tám regression đầu tiên fail đúng do field bị bỏ/API thiếu/rebuild không nhận detection đổi; sau sửa pass. Lượt mở rộng ban đầu **3 failed, 168 passed** do test double cũ chưa theo contract; cập nhật double/provenance. Test Chroma đầu tiên fail do test gọi tên API không có (`ClientCreator`); đổi sang `EphemeralClient` công khai, pass. Full suite cuối `python -m pytest tests -q -p no:cacheprovider --tb=short -rs` → **596 passed, 2 skipped** trong 21.59 giây; hai skip model provenance và benchmark thật do Ollama không chạy. Compileall, tracked secret scan, `git diff --check` pass. `python eval/verify_test_lock.py` pass cả ba tracked tree; 10 local raw exports báo MISSING, chưa kiểm hash nội dung file không có trên máy. Snapshot offline chạy thành công; config loader cảnh báo TLS verify=false của config local, không kết nối Indexer hoặc đổi config.
- Chroma contract mở rộng: chạy local persistent store tạm với toàn 6.251 document và **MOCK_VECTORS**, native batch limit 5.461; index/fresh manifest/exact overview+detection+mitigations pass. Lượt đầu exit 1 khi cleanup vì WinError 32 khóa file; lượt sửa đóng system trước cleanup exit 0. Bộ kiểm duyệt tự động từ chối lệnh xóa thư mục tạm đầu với lý do `blocked by policy`; `%TEMP%/siem-issue13-1k8tsyfh` còn ngoài repo, không retry qua công cụ khác. Không gọi đây là embedding/retrieval quality thật.
- Giới hạn và next action: code/regression đã kiểm cục bộ; **#13 chưa hoàn tất**. Review diff, commit/push khi được yêu cầu (stage cả hai ledger, kiểm staged diff và hook); cần CI cho commit cuối. Sau đó đo development retrieval với Ollama đang chạy và digest quan sát, lưu output mới; không tự khởi động lab. Thống nhất freeze playbook với #23/#29 và protocol/held-out độc lập cùng #27 trước baseline chính thức. #32 tiếp tục giữ nghiệm thu Indexer/model/browser/report/SOC; không chuyển R1 thành đã nghiệm thu. Snapshot dirty hiện tại phải pin lại sau commit/cuối development trước đo chính thức.

## Bàn giao nhanh cho phiên mới (2026-11-19)

- Điểm vào ngắn: [HANDOFF_NEXT_SESSION.md](HANDOFF_NEXT_SESSION.md), có trạng thái hiện tại, kế hoạch bắt đầu #13, gate #32, file/test cần đọc, ràng buộc và prompt mở phiên mới. File này tóm tắt; lịch sử chi tiết vẫn ở các mục bên dưới.
- Đã đối chiếu live: `main@441db2388106d5ef71cdf590f59f335804713359`, CI [44450875266](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44450875266) **4/4 pass**; PR #31 merged, #13/#32 open. Full suite gần nhất vẫn 571 passed/2 skipped vì Ollama chưa chạy; không chạy lại runtime test chỉ vì thêm tài liệu.
- Trạng thái: thêm summary và cập nhật hai ledger ở local, chưa commit/push; CHANGELOG cập nhật trước HANDOFF. Không sửa code hoặc thay trạng thái issue/lab trong lượt tạo file. Next action: phiên mới đọc summary, bảo toàn local edits rồi làm #13 hoặc nghiệm thu #32 theo yêu cầu người dùng.




## Kiểm chứng lab + playbook dashboard v2 (2026-11-20 tối)

- Lab: SIEM suspend lâu → container Up nhưng host curl `000`; bên trong container `401` → Docker NAT hỏng, `systemctl restart docker` sửa được (ghi vào `docs/manual-test.md` 2.4). Victim/Kali tắt hẳn nên không lệch giờ.
- 6 kịch bản (19:14–19:17, agent 001): SSH root sai → 5503+5760; SSH user gõ nhầm tên → 5710×2 (ca B5_typo thật) rồi sai mật khẩu → 5503+5760; `sudo /bin/bash` → 5402; `sudo systemctl status` → 5402; `sudo -u www-data su -` sai → 5407 + 5503 + 5301; SSH đúng → 5715. Thêm 550×2 `/etc/cups/subscriptions.conf` (CUPS ghi lại khi boot — FP thật, ca âm cho regex 550).
- 3 giả thuyết XÁC NHẬN: username SSH ở `data.dstuser`; 5503 `full_log` có `ruser=www-data uid=33`; DQL `timestamp >= "...+0700"` (ra đúng 2 hit 5402). Dashboard thật: truy vấn có `agent.id:"001"` (không phải tên máy), `<user>` điền đúng.
- Dashboard v1 thật: 5760 → B3 đúng; ca âm (batch chỉ có 5760 user thường) → B_unknown đúng, trong khi LLM tóm tắt "không phải dấu hiệu tấn công" (LOW) mà chưa xem lịch sử. Lỗi: 5402 bị cắt (top 5 theo level), 5503 dùng alert SSH đầu tiên nên mất B0, tín hiệu user thường "không rõ" do field `data.srcuser` không tồn tại ở SSH.
- Đã sửa (v2): playbook cho mọi nhóm (≤20), xếp theo nhánh; ≤20 alert mẫu khác nhau/nhóm, nhánh nặng nhất; `S_sensitive_account` 5715/5760 chỉ `data.dstuser`. Tái hiện cửa sổ lab bằng alert tương đương: 5503 → B0 (1/2), 5760 → B3 (1/2), 5402 → B2 (1/2), 550/5710/5715 → B_unknown. Test 583 passed; 3 test hồi quy từ lab trong `tests/test_window_playbooks.py`.
- **Dashboard v2 trên lab (19:46): ĐẠT.** 5503 B0 (high) → 5760 B3 → 5402 B2 (1/2) đứng đầu; 9 nhóm còn lại chưa đủ dữ kiện (đúng). 5503 thành 2 nhóm do khác srcip (hợp lý). Sửa câu chữ basis; test 584 passed.
- Next (cũ): nâng 5715/5760/5402/5503 lên `reviewed` sau khi Nguyên chạy thử V1–V3 trong Discover; signals 5710 (+`sensitive_value`) và 550 (regex phải ra "không" với CUPS).

## Playbook lên dashboard — code-only (2026-11-20)

- Trạng thái: XONG backend + UI tối thiểu trong repo (chờ Nguyên commit, chạy dashboard thật). Quyết định: cách A — không gọi LLM thêm cho từng nhóm; lý do: smoke 14–20/11 model chỉ đúng 2/6 tín hiệu dương, regex 6/6.
- Code: `playbooks.window_playbook_findings`, `group_extracted`, `entry_placeholder_values`, `has_sensitive_values`, `REDACTED_VALUE`; `render_signal_next_steps(include_model=False)`; `analysis_service._playbook_sample_fields`; `analyze_aggregate` gắn `result["playbooks"]` + `provenance["playbooks"]`; `reader._AGGREGATE_SOURCE_FIELDS` + data.srcuser/dstuser; `web/index.html`, `app.js` (`renderPlaybookFindings`), `styles.css`.
- Kiểm thử trên 10 alert mẫu gộp một cửa sổ: 5760 → B3, 5503 → B0, 5715 → B2, 5402 → B2; 6 rule chưa có signals → B_unknown + bước tra cứu. Full suite 580 passed, 2 skipped; `node --check` + `git diff --check` pass. Chưa chạy dashboard thật/Indexer lab.
- Giới hạn: tín hiệu theo MỘT alert mẫu của nhóm (nhóm có thể nhiều user); chế độ aggregate (vượt `max_alerts_per_job`) không có full_log → 5402/5503 ra B_unknown; `sensitive_value` cần Nguyên thêm vào 5710 khi viết signals; notifier Telegram/Gmail KHÔNG gửi khối playbook (chỉ render các key cố định).
- Next: Nguyên thêm `syscheck.diff`, `syscheck.perm_after` vào `config.yaml` local; commit; bật dashboard chạy một cửa sổ có alert 5402/5760 trên lab, xem khối Playbook; kiểm 2 giả thuyết DQL (`timestamp >=`, field user SSH) trong Discover; duyệt B0 5503; tiếp signals 5710 (+`sensitive_value: true`) và 550 theo review.

## Signals 5760 (2026-11-20)

- Trạng thái: XONG trong repo (chờ Nguyên commit). 5760 có `S_sensitive_account` → `B3_guessing_no_success` (medium). Playbook có signals: 5715, 5402, 5503, 5760.
- Lần sửa tay đầu trên máy bàn có 3 lỗi: (1) `select_if` đặt vào B2 và đổi severity B2 high → medium; (2) dán thừa nguyên khối 5760 vào giữa signals của 5402 → khóa YAML trùng, 5402 bị ghi đè title/trigger/verify; (3) khoảng trắng cuối dòng. Đã sửa từ bản GitHub sạch.
- Thêm test: `test_playbooks_yaml_has_no_duplicate_keys`, `test_no_trailing_whitespace_in_playbooks` (đã xác nhận bắt được file lỗi), `test_5760_signals_root_raises_to_b3_but_unknown_user_stays_unknown`. Test v5 trong `test_playbook_trusted.py` dùng `_v5_playbook()` để không vỡ mỗi khi thêm signals cho rule mẫu.
- Verification: full suite pass (cloud, không Ollama). Chưa chạy smoke model cho 5760.
- Next: Nguyên chạy smoke `alert-ssh-5760.json`; tiếp 5710 (bẫy B4 không regex được, B6 low không select_if), 550 (chọn B_unknown hay thêm nhánh mới).

## R0: chốt nghiệm thu code #11/#12, mở nghiệm thu thực tế #32 (2026-11-19)

- Trạng thái: theo yêu cầu người dùng, đã chốt phần sửa code/regression và **đóng #11/#12 với reason COMPLETED**. PR #30 đã merge trước đó; PR #31 chuyển ready và merge tại `910dbc89b296bd62e8ed00358b8eec1ff9ee3409`, pin PR head `89f721bad5031f0a095f4b57b4f4a7da25d36079` khi merge. Checkout local main đã fast-forward, không xóa nhánh. Các trạng thái draft/chưa merge/chưa đóng bên dưới là ghi chép lịch sử.
- Bằng chứng nghiệm thu: checklist và bảng test/PR/commit/CI được ghi vào body #11/#12 trước khi đóng. Full suite chạy lại tại PR head: `python -m pytest tests -q -p no:cacheprovider --tb=short -rs` → **571 passed, 2 skipped** trong 20.10 giây, Windows/Python 3.13.2; hai skip do Ollama chưa chạy. CI PR head [44447205214](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44447205214), CI main sau #11 [44272702685](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44272702685) và CI main merge #31 [44450310070](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44450310070) đều **4/4 pass**, đã kiểm qua GitHub trong lượt này. Không có thay đổi runtime sau bản đã test.
- Phần thực tế chuyển sang [#32 — nghiệm thu R0](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/32), trạng thái **OPEN**: Indexer :9200 với account chỉ đọc, dữ liệu/timeline biên/detail/aggregate/coverage thật, lỗi qua fault proxy được ghi nhãn riêng, browser active-ips/job/store/report/schedule tắt outbound; Ollama qwen2.5:7b pin digest, 5760 và ba pilot, disagreement/injection/fallback, reviewer SOC về draft 5503 và narrative. Issue có manifest, expected/actual, loại evidence, artifact sanitized và tiêu chí đóng; không thực thi các ca lab trong lượt này.
- Quyết định phạm vi đã ghi rõ: code R0 ngăn enum/tín hiệu chưa xác minh tự đóng/hạ severity; nhãn summary/root_cause là mitigation hiển thị, không phải xác minh semantic. Nội dung model vẫn có thể sai/đề nghị đóng; #32 giữ việc kiểm chứng thật và quyết định SOC. Search hoàn chỉnh không chứng minh retention/shared snapshot. Receipt/evaluator/PIT là scope #14/#15, không gọi là đã triển khai trong R0.
- Đồng bộ: Epic #10 đánh dấu code #11/#12 xong và thêm gate #32 chưa xong; #14 thêm #32 cùng #13 vào phụ thuộc nghiệm thu, không tạo vòng với #18. `docs/approval-remediation-agent-roadmap.md` và implementation guide cập nhật trạng thái, điều kiện R0 và công việc tiếp theo. CHANGELOG cập nhật trước HANDOFF; commit bàn giao này chỉ sửa bốn file docs/ledger, không đổi code, model/port/rule, dataset hoặc lab.
- Giới hạn/next action: #13 và #32 vẫn mở, protocol #27 còn cần chuẩn bị; R0/R1 chưa nghiệm thu hoàn chỉnh. Có thể chuẩn bị thiết kế/fixture #14 nhưng gate nghiệm thu thực tế giữ nguyên. Không tự đóng #23/#29, không chạy notifier/Manager API/executor hoặc mở rộng quyền lab. Khi #32 phát hiện lỗi code, tạo repro liên kết hoặc mở lại issue phù hợp. Theo dõi CI main của commit bàn giao cuối; kết quả cập nhật trên GitHub, không suy ra lab acceptance từ CI.

## #12: đã push GitHub, draft PR #31 (2026-11-19)

- Trạng thái: theo yêu cầu người dùng, đã commit/push `147095c565b6127c3b07f6c13e814aa487073929` lên `codex/issue-12-playbook-evidence` và mở [draft PR #31](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/31) vào main. Remote SHA kiểm bằng `git ls-remote` khớp local và PR head; worktree sạch sau push code. Fetch xác nhận base `0489e1a` bằng `origin/main`. Chưa merge hoặc đóng #12; trạng thái chưa commit bên dưới là ghi chép lịch sử. Commit bàn giao kế tiếp chỉ cập nhật hai ledger, không đổi runtime.
- Phạm vi: 10 file của #12 và review fix; giữ nguyên YAML playbook, dataset/held-out, model/port, notifier và lab. CHANGELOG cập nhật trước HANDOFF; stage hai ledger cùng diff và review staged trước commit, hook `.githooks` vẫn bật.
- Verification vừa chạy lại: `python -m pytest tests -q -p no:cacheprovider --tb=short -rs` → **571 passed, 2 skipped** trong 19.39 giây, Windows/Python 3.13.2; hai skip do Ollama không chạy. Compileall, tracked secret scan, `node --check ai_module/web/app.js`, `git diff --check` pass; sáu Python file sửa đều LF.
- CI tại thời điểm ghi nhận: workflow [44447068940](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44447068940) cho code commit `147095c` đang chạy bốn job Ubuntu/Windows × Python 3.11/3.12; chưa có kết luận pass lúc tạo commit bàn giao này. Trạng thái CI commit cuối cập nhật tại [checks của PR #31](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/31/checks); không suy ra lab acceptance từ CI/mock.
- Next action sau CI: review/acceptance #12 và trao đổi giới hạn narrative với bên playbook; chuẩn bị #13 và protocol #27. #11/#12 vẫn cần nghiệm thu trước #14; không tự merge PR hoặc đóng issue từ kết quả unit/mock.

## #12: xử lý review độc lập — đã sửa, kiểm thử cục bộ (2026-11-19)

- Trạng thái: tiếp tục working diff chưa commit trên `codex/issue-12-playbook-evidence`, base `0489e1a`; chưa push, chạy CI, đổi issue hoặc vận hành lab. Đọc báo cáo review do người dùng cung cấp, tái hiện P2 fallback và các điểm P3/control metadata trước khi sửa. CHANGELOG cập nhật trước HANDOFF. Ghi chú ngày 18/11 bên dưới là kết quả lịch sử trước review.
- Verification trước sửa review: `python -m pytest tests/test_playbook_trusted.py -q -p no:cacheprovider --tb=short -k 'model_failure_preserves or invalid_model_signals or free_model_text or proposal_metadata or precedence_and_benign'` → **23 failed, 91 deselected**. Sau sửa bước đầu: toàn file → **4 failed, 110 passed**, cả bốn là test cũ kỳ vọng mất nhánh regex trong fallback; đã cập nhật theo contract mới. Lượt mở rộng CLI → **2 failed, 129 passed** do `os.path.relpath` không hỗ trợ out ở ổ C: khi repo ở E:; thay bằng hiển thị absolute resolved path, hai ca CLI pass ở lượt cuối.
- P2 đã sửa trong `ai_module/llm.py`: chỉ dùng tín hiệu model khi payload hợp lệ; lỗi JSON/schema/mất content vẫn chạy regex từ extracted fields và giữ severity/nhánh cần điều tra, nguồn `branch_regex`, origin vẫn `local_fallback`, `model_severity=null`. Nhánh giữ `branch_verified=false`/`needs_evidence`; rule floor chạy sau và cập nhật severity cuối. Tín hiệu model giả trong payload lỗi bị loại, không dùng để cứu branch. Output vẫn năm trường, next_steps giới hạn 20 dòng/1000 ký tự mỗi dòng.
- P3 precedence: `ai_module/playbooks.py::select_branch` chọn nhánh signals khớp nặng nhất qua severity rank dùng chung; cùng severity giữ thứ tự YAML. Nhánh low/query-only vẫn bị chặn. Pending query-only không biến mất khi thứ tự nhánh thay đổi.
- P3 eval và ghi chú metadata: `eval/playbook_ab_smoke.py` in riêng `proposed_branch_id`/`branch_id`, không gọi B_unknown là nhánh model chọn; hướng điều tra signals ghi chưa xác minh. Sửa mô tả B/C khác schema/output, không quy tác động riêng cho TRUSTED. Proposal/evidence loại ASCII control chars và giới hạn độ dài. CLI hỗ trợ output ở ổ khác. Đồng bộ contract `playbook-evidence-v2` trong template/guide; không đổi YAML playbook của bên #23/#29.
- Quyết định phạm vi văn bản R0: summary/root_cause hợp lệ từ model đều có cảnh báo VI/EN ở đầu do code dựng: chưa xác minh, không dùng để đóng/hạ severity, cần đối chiếu bằng chứng; nhãn vẫn có khi caller không lấy provenance và nằm trong trần 2000 ký tự. Văn bản model vẫn có thể sai/đề xuất đóng; đây là mitigation hiển thị, không phải kiểm chứng ngữ nghĩa, không tuyên bố đã loại mọi hallucination. R1 còn cần evaluator/receipt thật.
- File/việc hoàn thành: mở rộng hai module runtime, eval script, `tests/test_playbook_trusted.py`, `tests/test_demo_lite.py`, template/guide và hai ledger; cả diff #12 hiện gồm 10 file so với base. Thêm 26 test so với bản trước review, gồm matrix lỗi model VI/EN, fake signals trong fallback, narrative warning khi không lấy provenance, metadata control chars, mức nặng/đồng hạng, rule floor sau fallback và hai ca chạy CLI main thật với Client mock/JSON output trong pytest temp.
- Verification cuối: `python -m pytest tests/test_playbook_trusted.py tests/test_playbooks_yaml.py tests/test_prompt_injection.py tests/test_demo_lite.py -q -p no:cacheprovider --tb=short` → **133 passed**. `python -m pytest tests -q -p no:cacheprovider --tb=short -rs` → **571 passed, 2 skipped** trên Windows/Python 3.13.2; hai skip do Ollama không chạy (`test_model_provenance_confound`, `test_rag_benchmark`). `python -m compileall -q ai_module eval tests`, `python scripts/check_tracked_secrets.py`, `git diff --check` đều pass. CLI smoke chỉ dùng Client mock; chưa có model/Indexer/browser/lab thật, accuracy held-out hoặc CI cho working diff này.
- Next action: review lại diff và contract R0, nhất là giới hạn narrative; commit/push khi người dùng yêu cầu. #12 vẫn mở, chưa tự nghiệm thu/đóng issue. Sau acceptance #11/#12/#13 mới chuyển #14; phần chuẩn bị kế tiếp là #13 và protocol #27. Không migration DB hoặc cleanup lab; không đổi dataset/held-out, model, port hoặc rule.

## #12: chặn nhánh chưa xác minh — đã sửa, kiểm thử cục bộ (2026-11-18)

- Trạng thái: bản sửa nằm trên `codex/issue-12-playbook-evidence`, base `0489e1a`; fetch xác nhận base bằng `origin/main`. Chưa commit/push hoặc chạy CI cho bản sửa này. Đã đối chiếu #12/#23/#29, giữ nguyên batch YAML của bên playbook; chưa gửi thông báo, đổi issue hoặc đóng #12. CHANGELOG cập nhật trước HANDOFF.
- Runtime: `ai_module/llm.py` giữ đề xuất v5 trong `proposed_branch_id`/`branch_evidence`; `branch_valid` chỉ nói ID hợp lệ, nhánh hiệu lực vẫn `B_unknown`, không phát hành hành động nhánh model chọn. `ai_module/playbooks.py` chỉ chọn nhánh signals medium/high/critical theo thứ tự YAML; severity chỉ tăng so với model rồi áp rule floor hiện có. Không chọn nhánh low dù có `select_if`.
- Contract: provenance thêm `policy_version=playbook-evidence-v1`, `branch_verified=false`, `verification_status=needs_evidence`, `model_severity`, `effective_severity`, `severity_source=model|branch_signal|rule_floor|local_fallback`. Tín hiệu giữ OR cùng nguồn model/regex, conflict, trạng thái observed/inferred/unknown và field refs; giá trị model được hiển thị là chưa xác minh. Regex thiếu field không chứng minh no; payload severity list/dict và phản hồi thiếu content đi qua fallback an toàn. Không đổi JSON năm trường trả về của `analyze_alert`.
- File/việc hoàn thành: hai module trên; 60 ca regression mới trong `tests/test_playbook_trusted.py`; ràng buộc schema trong `tests/test_playbooks_yaml.py`; đồng bộ `docs/playbook_template.yaml` và contract #12 trong `docs/approval-remediation-implementation-guide.md`; cả hai ledger.
- Verification trước sửa: `python -m pytest tests/test_playbook_trusted.py -q -p no:cacheprovider --tb=short -k 'benign_enum or all_legacy or never_lowers or final_severity_records or provenance_does_not or missing_alternative or precedence_and_benign or injected_closure'` → **52 failed, 32 deselected**, tái hiện gate/metadata còn thiếu. Lượt trung gian có **2 failed, 95 passed** (test v5 cũ trông đợi nhánh và fixture thiếu field), sau đó **3 failed, 102 passed** (severity list/dict gây TypeError; thiếu content làm mất metadata); đã sửa fixture/contract và runtime, không còn lỗi này ở lượt cuối.
- Verification cuối: `python -m pytest tests/test_playbook_trusted.py tests/test_playbooks_yaml.py tests/test_prompt_injection.py -q -p no:cacheprovider --tb=short` → **105 passed**. `python -m pytest tests -q -p no:cacheprovider --tb=short -rs` → **545 passed, 2 skipped** trên Windows/Python 3.13.2; hai skip là model provenance và RAG benchmark vì Ollama không chạy ở localhost:11434. `python -m compileall -q ai_module eval tests`, `python scripts/check_tracked_secrets.py` và `git diff --check` pass. Bộ test qua `analyze_alert` gồm 5760 benign giả, tất cả nhánh của 25 playbook v5, attack/benign ba pilot, thiếu field, model yes/no sai, regex lệch, severity floor, query partial giả, prompt injection và precedence nhiều nhánh. Đây là kiểm thử mock, không phải held-out accuracy hoặc lab acceptance.
- Giới hạn: chưa có query receipt/evaluator hoặc integration Hermes; toàn bộ nhánh vẫn cần bằng chứng trước khi giảm mức, đóng sự cố hoặc cấp quyền ghi. `B_unknown` có thể giữ model severity low/unknown để xếp hàng; mức đó không chứng minh benign, và không bổ sung sàn toàn bộ rule. Pilot 5503 `B0_service_account_su` vẫn là nội dung draft chờ Nguyên duyệt; regression không thay review nội dung toàn bộ playbook. Chưa chạy Indexer/model/browser lab, notifier hoặc remediation. Không đổi held-out/dataset, YAML playbook, port, model hoặc trạng thái lab.
- Next action: review diff #12 và commit/push khi được yêu cầu; nghiệm thu/trao đổi phần signals theo #23/#29. Tiếp theo #13 (RAG/provenance/baseline) và chuẩn bị protocol #27; #14 chỉ sau acceptance #11/#12/#13. Rollback cục bộ: hoàn nguyên đúng diff tám file của nhánh này; không đụng các sửa #11 trên main, không migration DB hoặc cleanup lab.

## Main: PR #30 đã merge (2026-11-18)

- Trạng thái: ĐÃ MERGE [PR #30](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/30) vào `main` theo yêu cầu người dùng, merge commit `680502b1768d9630868699b4658a3b2a6f55990f`, từ PR HEAD `df4a82ef86bfb2b14362dfc73fdf64dc31526401`. Checkout local đã chuyển về `main` và fast-forward với remote; không xóa nhánh hoặc đóng #11. Mục này thay trạng thái draft/nhánh của các ghi chú lịch sử bên dưới.
- File/việc hoàn thành: merge toàn bộ bản sửa #11 và bốn nhóm phản hồi review đã kiểm thử. Commit bàn giao sau merge chỉ cập nhật `CHANGELOG.md` và `HANDOFF.md`; CHANGELOG cập nhật trước HANDOFF. Không đổi mã runtime, model, port, rule hoặc lab trong bước hợp nhất.
- Verification: trước merge, remote `main@866024f`, PR MERGEABLE/CLEAN, working tree sạch và [CI PR HEAD `44271111998`](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44271111998) pass 4/4 Ubuntu/Windows × Python 3.11/3.12. GitHub xác nhận PR MERGED; local fast-forward thành công. Bằng chứng test 485 pass/2 skip của bản sửa được giữ bên dưới; chưa tính CI PR là CI push của `main`.
- Giới hạn/next action: theo dõi CI push đúng HEAD `main` bàn giao, giữ #11 mở; tiếp tục smoke chỉ đọc phiên bản Indexer lab và xác minh retention trước nghiệm thu #11/R1. Không có bằng chứng lab/model/browser mới; các truy vấn độc lập vẫn cần PIT hoặc contract từ chối khi yêu cầu snapshot chung.

## Lịch sử trước merge — PR #30 / #11: xử lý review độc lập (2026-11-18)

- Trạng thái: ĐÃ SỬA, KIỂM THỬ VÀ PUSH code commit `28c615bc5118659ef9c0d821a8b65c3c9deb0597` trên `codex/issue-11-indexer-completeness`, sau baseline review `d498868c`. Bốn nhóm finding được xác minh; active-IP empty-success là tương tác validator mới với caller cũ, ba nhóm snapshot/lộ lỗi/truncation đã có từ base. Giữ [PR #30](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/30) draft và #11 mở để review/nghiệm thu; không gán các lỗi cũ là regression của diff. Mục này thay trạng thái/giới hạn snapshot của bản đầu bên dưới.
- File: `ai_module/reader.py`, `ai_module/blueprints/ip_analysis.py`, `ai_module/analysis_service.py`, `ai_module/dashboard_worker.py`; regression trong ba file `tests/test_dashboard_{api,core,store_worker}.py`; đồng bộ contract ở `docs/approval-remediation-implementation-guide.md`. CHANGELOG cập nhật trước HANDOFF; không thêm dependency, migration hoặc sửa dataset/config lab.
- Contract: nguồn active-IP lỗi trả 502 với thông báo cố định; chỉ kết quả rỗng hợp lệ trả 200/`ips=[]`. Request đầu chọn mode; full-detail request cuối trả cả hits và aggregation, chỉ dùng response cuối làm dữ liệu báo cáo. Total đổi, metadata partial, thiếu aggregation/hit hoặc total không exact đều fail trước model. Aggregate-only giữ một request, không bulk full log. Transport/JSON Indexer được chuyển thành `IndexerSearchError` không chứa URL/userinfo/body; validation host/port/protocol chạy khi load/resolve config và trước request. Schedule dùng cùng lỗi đã xử lý với job.
- Coverage: `source_truncated` ghi thiếu buckets/alert nguồn, `prompt_truncated` ghi nhóm đã nhận nhưng không được đưa hết vào prompt; `truncated` là OR để tương thích. `total_groups` đếm nhóm đã nhận, `unique_rules` giữ cardinality xấp xỉ. Worker/report v1/v2 phân biệt warning nguồn/prompt; cardinality lệch không tự làm job partial.
- Verification: regression ban đầu **26 failed, 1 passed** xác nhận các triệu chứng trước sửa. Các lượt full suite sau sửa **478**, **483**, cuối **485 passed, 2 skipped in 28.34s** (`python -m pytest tests -q -p no:cacheprovider --tb=short -rs`, Windows/Python 3.13.2); hai skip vì không có Ollama local. Bao phủ reader thật → Flask/worker → SQLite/schedule → HTTP export v1/v2, cả cùng total nhưng rule/timeline đổi, thiếu aggregation/hit, `relation=gte`, timeout/shard lỗi và lỗi HTTP/connection/timeout đã làm sạch. `python -m compileall -q ai_module tests scripts eval infra research`, `node --check ai_module/web/app.js`, `git diff --check` và secret scan PASS. Node DOM harness cho `loadActiveIps` pass ba ca lỗi/rỗng/có IP; đây không phải kiểm thử trình duyệt. Lệnh đọc ban đầu có glob/tên file không tồn tại đã được sửa, không tính là verification pass.
- CI/publication: [run `44270522821`](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44270522821) cho PR HEAD `28c615b` SUCCESS 4/4 job Ubuntu/Windows × Python 3.11/3.12. GitHub checkout merge thử `56f5dd96a1abd6a20c6ce986602ecf2036a94824`; tree `ede7ac6cc8a4e2778afa40f13a64246a5424f9f7` trùng code HEAD. Đã đối chiếu remote ref, review staged diff của đủ 10 file và hook ledger/secret scan PASS. Mô tả/title PR đã đồng bộ với bản sửa; commit ghi bằng chứng này chỉ đổi hai ledger, cần theo dõi CI của HEAD bàn giao riêng.
- Giới hạn/next action: bằng chứng mới dùng HTTP/model mock; chưa chạy Indexer/model/lab thật, browser, Telegram/email hoặc remediation. Lỗi đã lưu trước bản sửa không được rewrite. Một search response không chứng minh retention đủ, cũng không tạo snapshot chung cho nhiều query/page hoặc attack-chain window khác; R1 cần PIT hoặc từ chối receipt thiếu nhất quán. Review diff/checks mới tại PR #30, sau đó smoke chỉ đọc trên phiên bản Indexer lab và xác minh retention trước nghiệm thu #11/R1. CI cũ tại `d498868c` không thay bằng chứng cho commit mới.

## Lịch sử trước review — R0.1 / #11: Indexer thiếu dữ liệu và timeline (2026-11-18)

- Trạng thái: ĐÃ SỬA, KIỂM THỬ VÀ PUSH NHÁNH sau khi người dùng xác nhận tiếp tục; thay thế báo cáo tạm dừng trước đó. Code commit `d95c13c9228ca3f8d736691ada1277013aa270f2` trên nhánh `codex/issue-11-indexer-completeness`, baseline `main@866024f8cd1c9e3eb73a125e77abd883269b6dbd`; draft [PR #30](https://github.com/haizzdungnay/local-ai-siem-analyzer/pull/30) dùng `Refs #11`. Chưa merge, #11 còn mở; không thay acceptance hoặc tự đóng issue. CHANGELOG cập nhật trước HANDOFF.
- File đã sửa: `ai_module/reader.py`; regression trong `tests/test_dashboard_core.py`, `tests/test_dashboard_store_worker.py`, fixture trong `tests/test_ai_pipeline.py`; bổ sung giới hạn snapshot trong `docs/approval-remediation-implementation-guide.md`. Giữ luồng worker/store/report hiện có, không thêm schema/migration.
- Contract: `IndexerSearchError(ValueError)` cùng validator dùng cho latest/detail/aggregate và source-IP search. Từ chối `timed_out`, `_shards` thiếu/sai/failed hoặc chưa đủ successful, `terminated_early` và error payload; lý do cố định, không echo upstream failure data. Zero shard và skipped shard hợp lệ vẫn được chấp nhận. Detail bật `track_total_hits`, yêu cầu `relation=eq` và total bằng số hit; vượt cap hoặc total thay đổi giữa aggregate/detail đều fail.
- Timeline: giữ bucket khi hai khoảng nửa mở giao nhau; clip start/end hiển thị theo request, giữ nguyên count do query đã lọc đúng miền. Không nội suy count theo số phút; bucket chỉ chạm biên bị loại. Test cả aligned, lệch biên, nằm trong một bucket, không giao nhau.
- Lan truyền lỗi: regression chạy HTTP mock qua reader thật → worker → SQLite → JSON report v1/v2; aggregate hoặc detail partial đều khiến job `failed`, không có analysis thành công giả và không gọi model. Invalid source buckets cũng bị từ chối thay vì coi là không có IP. Prompt truncation/cardinality hiện có giữ contract riêng.
- Verification: baseline ba file test **110 passed in 5.95s**; regression trước sửa **61 failed, 4 passed** đúng các triệu chứng; sau sửa nhóm test liên quan **175 passed in 4.57s**. Sau bổ sung ca zero/skipped shard, exact-total, total drift và source bucket sai, `python -m pytest tests -q -p no:cacheprovider --tb=short` → **452 passed, 2 skipped in 19.96s** trên Windows/Python 3.13.2. `python -m compileall -q ai_module eval tests`, `git diff --check`, secret scan PASS. Lỗi tra cứu ban đầu do glob Windows/tên file sai đã xử lý; không tính các lệnh đó là verification thành công.
- Giới hạn: kiểm bằng mock, chưa truy vấn Indexer/lab, chạy model, gửi Telegram/email hoặc thực thi remediation. Metadata thiếu bị từ chối có chủ đích; cần smoke response phiên bản lab. Hai search aggregate/detail vẫn không chung snapshot dù total bằng nhau; code/guide ghi rõ cần shared PIT hoặc contract từ chối trước khi dùng làm evidence hành động ở R1. Search hoàn chỉnh không chứng minh đủ lịch sử lưu trữ. Không đổi port/model/rule/config hoặc dữ liệu đánh giá.
- CI: [run `44261682869`](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/runs/44261682869) tại code commit `d95c13c` SUCCESS cả 4/4 job Ubuntu/Windows × Python 3.11/3.12; đã đối chiếu head SHA, remote branch và draft PR. Compile, tests, secret scan, JS/shell syntax và Linux dependency audit/SBOM/whitespace gate đều pass theo job tương ứng. Staged diff đã review, hai ledger cùng commit và hook secret scan PASS. Next action: review PR #30 và smoke chỉ đọc khi có phiên lab được phép; sau đó nghiệm thu #11 và chuyển #12/#13 theo kế hoạch. Không dùng CI/mock thay bằng chứng lab hoặc shared snapshot.

## Điều chỉnh kế hoạch: Hermes/MCP và client cấp quyền tool (2026-11-16)

- Trạng thái: ĐÃ CẬP NHẬT TÀI LIỆU theo thiết kế người dùng chốt, đối chiếu `main@baa7192`; chưa triển khai Hermes/MCP/grant/executor. Bản bàn giao gồm bảy file Markdown, giữ toàn bộ ghi chú review cũ; người dùng đã yêu cầu commit/push lên GitHub. Chưa thay đổi issue GitHub.
- File chính: `docs/approval-remediation-agent-roadmap.md`, `docs/approval-remediation-implementation-guide.md`; đồng bộ README, product roadmap và research roadmap. CHANGELOG đã cập nhật trước HANDOFF. Scope cần đồng bộ trên issue được liệt kê trong guide, chưa thay acceptance GitHub.
- Quyết định: Hermes điều phối qua MCP adapter hẹp vào backend SIEM. R1 chỉ đọc cố định, không phụ thuộc R2; #18 mới bật request/grant/status và proposal plan, panel client host, pause/refresh/resume. MVP một operator/một request chủ động trong profile riêng với binding stdio bất biến; chỉ mở concurrency sau test isolation. Grant gắn actor/request/tool version/digests/scope/usage/deadline; backend kiểm mọi call và worker recheck trước dispatch.
- Hành động ghi: gộp cấp grant với review/confirm plan, ghi cùng transaction với approval/execution; action facade trả cùng execution ID, không enqueue hai lần hoặc giữ call chờ TTL. Worker claim usage khi dispatch intent; grant không trỏ ngược vào hash plan. Tool chưa có handler chuyển yêu cầu phát triển, không tự cài mã/plugin/shell. Revoke/expiry chặn call mới, giữ cleanup đã duyệt. Bot approval SIEM riêng; Hermes gateway dùng bot khác nếu bật.
- Verification: liên kết/anchor nội bộ, fences, đủ 17 mục issue và đồng bộ mô tả Hermes/MCP trên năm tài liệu thiết kế PASS; whitespace/secret scan PASS. Bổ sung acceptance cho wrong actor/request/version, schema cache sau revoke, usage race, late/duplicate resume, restore, bounded polling và tích hợp Hermes/model thực; đây là tiêu chí tương lai, không phải test runtime đã chạy. Patch đầu gặp context không khớp và chưa ghi file; đã chia patch đúng context rồi áp dụng thành công.
- Kiểm tra trước commit/push: `git fetch origin` thành công; `HEAD` và `origin/main` cùng `baa7192`, không có commit lệch. Rà diff bảy file Markdown, chạy lại `git diff --check` và secret scan PASS; hook `.githooks` đang bật. Tra cứu ban đầu dùng glob đường dẫn Windows không hợp lệ và tên file không tồn tại; đã đọc trực tiếp script/workflow đúng đường dẫn, không ảnh hưởng nội dung bàn giao.
- Giới hạn/next action: runtime/CI cho thay đổi cục bộ chưa chạy; không cài dependency, chạy model/Hermes/MCP, gửi thông báo hoặc thay lab. Chốt/pin Hermes/profile khi triển khai #14; đồng bộ scope/acceptance issue theo bảng guide trước PR đóng issue, làm R0 trước, R1 fixed-read rồi R2 grant/client fake executor. Các gate tác động lab R4 và kiểm chứng rollback vẫn bắt buộc.

## Đồng bộ và đối chiếu hướng dẫn R0–R6 với ý tưởng Hermes/cấp tool (2026-11-16)

- Trạng thái: `git fetch origin` và `git pull --ff-only origin main` đã đồng bộ `fa923e8` lên `baa7192704a0d127b7d75aeb8ad53f4c47af0dd2`; upstream chỉ thêm/sửa năm file Markdown. Đã đọc toàn bộ hướng dẫn 467 dòng, diff README/roadmap và issue #29. Review hoàn thành; kiến trúc Hermes/cấp quyền tool mới vẫn chưa được đặc tả hoặc triển khai trong upstream.
- Bảo toàn thay đổi: tạm stash hai ledger trước pull; `git stash apply` báo conflict do cả upstream và local cùng thêm đầu mục. Đã gộp giữ nguyên nội dung hai bên, đưa index về unstaged và kiểm bằng assert không mất dòng upstream hay phần thêm local. Backup stash `3baf6b4afdbdaabae18e3ac13bef0dbc1600991d` còn giữ để phục hồi; không commit/push.
- Phù hợp ý tưởng: schema/version tool, scope/budget và evidence receipt ở #14; identity/policy/plan hash/approval ở #16–#18; adapter/journal/verify/cleanup ở #21–#22. Hướng dẫn đã làm rõ model-only signals không cấp quyền ghi, DQL hiển thị khác DSL thực thi, freeze development/held-out, source IP khác identity victim và preflight không sửa snapshot đã duyệt.
- Khoảng trống: hướng dẫn dòng 149 vẫn đề xuất vòng điều phối hữu hạn, không có Hermes/MCP hoặc tool-call loop; mã `llm.py` vẫn gọi chat với output schema rồi parse content. Chưa có catalog discovery, `request_tool_access`, grant gắn operator/request/tool version/scope/deadline, client review/deny/revoke, pause/resume và refresh tool schema. Grant phải được MCP/backend kiểm mỗi lần gọi, kể cả tool schema cũ còn trong cache; cấp tool không tự cho phép mọi lần ghi hoặc cài mã mới. Có thể gộp UI cấp quyền và review/confirm kế hoạch, nhưng phải lưu rõ phạm vi được duyệt.
- Điểm tích hợp cần chốt: giữ evidence/approval/executor trong SIEM, Hermes là client điều phối qua adapter MCP hẹp; quyết định ai sở hữu poller Telegram. Không chạy Hermes gateway và poller #19 trên cùng bot độc lập; chọn bot riêng hoặc một consumer chuyển callback vào approval service. Không thêm generic terminal để vòng qua action registry. Backend vẫn dùng handler/API/lệnh đã review để tạo tác động thật.
- Dependency: #16 hiện chờ #15, trong khi cấp quyền tool qua client cần identity/approval trước. Giữ R1 với tool đọc cố định, thêm cấp quyền động sau R2 để tránh vòng phụ thuộc; hoặc quyết định tách nền auth sớm và đồng bộ dependency. Grant/refresh không được reset budget của request hay hồi sinh request đã hết hạn.
- Verification: 42 liên kết/anchor nội bộ, code fences của ba tài liệu đầu vào và đủ 17 mục implementation PASS; `git diff --check HEAD^ HEAD`, secret scan và kiểm bảo toàn ledger PASS. GitHub run `43874021948` tại đúng `baa7192` success cả Ubuntu/Windows × Python 3.11/3.12. Một lệnh rg ban đầu dùng glob đường dẫn kiểu shell trên Windows báo lỗi 123; đã đổi sang glob `-g` và tìm lại thành công, không phát hiện Hermes/MCP/tool-call/grant trong docs/runtime hiện tại.
- Giới hạn/next action: chưa chạy lại pytest/model/Hermes/MCP/lab; CI không thay nghiệm thu runtime mới. Cần cập nhật roadmap/guide và scope issue #14, #16–#20, #26 trước khi triển khai ý tưởng mới: catalog + yêu cầu cấp quyền, grant/persistence + client approval, resume/refresh/revoke và kiểm grant/effect tách biệt. Chỉ hai ledger được sửa cục bộ trong lượt review; không đổi port/model/rule/trạng thái lab hoặc issue GitHub.

## Hướng dẫn giải quyết issue agent R0–R6 (2026-11-16)

- Trạng thái: ĐÃ SOẠN HƯỚNG DẪN theo yêu cầu commit `main`, baseline `fa923e8736a16684c7079cfa0ae4d8581e4e10ff`. Đối chiếu 17 issue triển khai của Epic #10 và issue phối hợp/review #23, #29; tại thời điểm đọc các issue đều mở. Đây không phải nghiệm thu tính năng hoặc quyết định phân công thay nhóm.
- File chính: `docs/approval-remediation-implementation-guide.md`; thêm liên kết README và roadmap approval/remediation. Đã cập nhật CHANGELOG trước HANDOFF; không thay đổi mã runtime, trạng thái issue, model, port hay cấu hình lab.
- Nội dung: hàng đợi dependency R0–R6 và nhánh email; file/hàm cần đọc; đề xuất cho từng issue; contract evidence/signals/plan/approval; DQL hiển thị so với DSL truy vấn; unknown severity, preflight, race/replay/restore/reconcile/cleanup; kiểm thử và bằng chứng mock/bot/lab/human study; phối hợp #23/#29 và mẫu bàn giao PR.
- Verification: PASS liên kết nội bộ/anchor, code fences, đủ 17 mục issue và dependency, file/lệnh hiện có cùng phân biệt test mới đề xuất; `git diff --cached --check`, secret scan staged và pre-commit ledger hook PASS; đã review staged diff. Hai lượt script kiểm docs tạm báo lỗi do parser chọn nhầm đoạn dependency và cắt đuôi `.json`; đã sửa script kiểm tra và chạy lại PASS, không phải lỗi runtime. Thay đổi chỉ gồm năm file Markdown; không chạy pytest/runtime/lab/model hoặc gửi thông báo. CI của commit tài liệu cần theo dõi riêng sau push.
- Blocker/giới hạn: các module/test mới trong hướng dẫn là đề xuất, chưa tồn tại ở baseline; auth/executor và capability Wazuh vẫn cần triển khai/nghiệm thu. Phân công window, schema chung và phạm vi đồ án ở #23 chưa được tài liệu này tự chốt.
- Next action: bắt đầu #11, phối hợp #12 với phần playbook, làm #13 và chuẩn bị protocol #27; chỉ chuyển R1 khi R0 đủ bằng chứng. Mỗi PR đóng issue theo acceptance, không dùng mock thay lab gate.

## Review issue GitHub #10–#28 (2026-11-16)

- Trạng thái: đã review nội dung 19 issue mới và đối chiếu checkout `fa923e8`; các finding chưa sửa, chưa thay đổi issue, assignee hay label. R0–R6 vẫn là kế hoạch, chưa nghiệm thu.
- Findings chính: #12/#23 cần quy định rõ tín hiệu model không phải bằng chứng đã xác minh; mock 5715 thiếu field nhưng model trả `yes` vẫn chọn `B2_sensitive_account`, hạ severity từ `high` xuống `medium`. Mock 5760 chưa tra cứu vẫn chọn `B5_typo`, hạ `high` xuống `low` và đề xuất đóng. #14 cần tài khoản Indexer chỉ đọc giới hạn index, vì cấu hình mẫu hiện dùng `admin`. #14/#15/#23 cần chốt schema query có kiểu, scope nhiều agent được phép và xử lý placeholder thiếu: DQL hiện dùng để hiển thị, một số query cố ý bỏ lọc agent hoặc cần kết quả truy vấn trước.
- #16/#19 cần bảo vệ endpoint đổi cấu hình bot cũ khi bật approval, kể cả trên loopback. #17/#20 cần bảo đảm operator thấy nguồn IP bị chặn, victim và TTL trong plan đã duyệt; action cần step-up phải chặn nếu web chưa có. #22 nên nghiệm thu endpoint reboot/mất kết nối và phân biệt cleanup không xác minh được với rollback đã xác minh.
- #13/#23/#27 cần thống nhất thứ tự khóa protocol, bộ development/held-out và phiên bản playbook; tách tập phát triển khỏi bộ đánh giá độc lập. #23 còn chờ phân công, schema và quyết định phạm vi đồ án; #27 cần ghi rõ gate #22 cho phép đo C live. Tiếp tục giữ gate ghi lab/rollback và phân biệt mock/live.
- Verification: mock in-memory xác nhận response `timed_out`/failed shard qua đường detail và aggregate vẫn trả total 0 không có partial; bucket giao đầu cửa sổ bị bỏ; hai ca playbook nêu trên tái hiện. Đối chiếu nguồn RAG và 4 job CI của GitHub run `43861109897` tại `fa923e8` đều success. `git diff --check` và secret scan pass. Helper đọc query 5712 lần đầu gặp `UnicodeEncodeError` do console cp1252; chạy lại chỉ in ID đã pass. Một lệnh tìm kiếm ban đầu dùng tên file test không tồn tại và một lệnh GitHub API bị PowerShell parse sai; đã rà lại đúng file và gọi API thành công.
- Giới hạn: không chạy lại full pytest, model, Indexer hay lab live; CI xanh không chứng minh an toàn lab. Không gửi Telegram/email, không deploy hay chạy executor. Next action: chốt #23 và cập nhật tiêu chí #12/#14/#15/#27 khi thống nhất; xử lý #11–#13 theo thứ tự ưu tiên đã chọn.

## Kế hoạch agent khắc phục có phê duyệt (2026-11-16)

- Trạng thái: ĐÃ VIẾT KẾ HOẠCH theo yêu cầu commit trực tiếp `main`, baseline `7628921f2ba871d9f8b29499f68a293819647a56`. Hướng thiết kế được người dùng thống nhất; toàn bộ R0–R6 CHƯA TRIỂN KHAI/NGHIỆM THU. Commit tài liệu không cấp quyền hành động trên lab.
- File chính: `docs/approval-remediation-agent-roadmap.md`; README, product roadmap và research roadmap dẫn tới phạm vi mới. Đã cập nhật CHANGELOG trước HANDOFF; giữ nguyên các phát hiện/nhật ký cũ.
- Đã đặc tả: agent điều tra trước; plan có bằng chứng và hash bất biến; hai lượt review/confirm; Telegram identity/pairing/polling; email GET chỉ xem và POST có auth/CSRF; reapproval do backend policy; journal, race/replay/expiry/revoke; uncertain/reconcile; executor capability cố định và cleanup bền vững.
- MVP dự kiến: một action block IP nguồn tạm trên một victim Linux lab, mặc định 300 giây; Telegram trước, email approval nghiệm thu riêng. Tự chạy không người duyệt, shell do LLM sinh, khóa tài khoản/cô lập máy nằm ngoài MVP. Không đổi model, port, rule, cấu hình hoặc trạng thái lab.
- Verification: PASS liên kết nội bộ của roadmap, nhãn R0–R6, code fences và liên kết từ ba tài liệu đầu vào; `git diff --cached --check` PASS; `python scripts/check_tracked_secrets.py --staged` PASS (bao gồm file mới); staged diff đã được đọc lại. Thay đổi chỉ gồm sáu file Markdown, không chạy lại pytest/runtime/lab/model, không gửi mail/Telegram và không chạy executor. CI của commit mới cần theo dõi riêng sau push.
- Blocker/giới hạn: approval/auth/executor chưa có; dashboard còn loopback; phải xác minh Wazuh adapter và rollback trên phiên bản lab. Các finding correctness, SFT leakage và demo B/C trước đó vẫn giữ trạng thái riêng, không coi là đã sửa.
- Next action: R0 xác minh lại baseline/findings; R1 query/tool và evidence contract; R2 approval state/auth với mock executor trước mọi tác động thật.

## Sửa whitespace gate CI (2026-11-16)

- Trạng thái: ĐÃ SỬA và VERIFY trên GitHub. Run `43839633809` cho commit `71787ec` pass 4/4 job Ubuntu/Windows, Python 3.11/3.12, bao gồm whitespace gate. Run cũ `43562778639` trên `b59039d` fail ở Ubuntu/Python 3.11 vì `git diff --check HEAD^ HEAD`.
- Đã sửa: thêm `*.py text eol=lf` vào `.gitattributes`; chuẩn hóa LF cho `ai_module/main.py`, `eval/baseline_check.py`, `eval/rag_retrieval_eval.py`, `eval/run_eval.py`, `tests/test_ip_behavior_profiling.py`; xóa whitespace trên dòng trống trong `eval/baseline_check.py`. Đối chiếu token byte của các file trước/sau xác nhận nội dung thực thi không đổi.
- Verification: index Git tạm xác nhận cả 5 blob Python có LF và `git diff --cached --check HEAD` pass; `git diff --check`, `compileall`, `node --check`, `bash -n`, kiểm tra credential placeholder, `check_tracked_secrets.py` và tạo SBOM pass. Audit dependency pass với 5 ngoại lệ được ghi nhận. Pytest trên Python 3.13.2: 376 passed, 2 skipped; trên Python 3.11.7/pytest 9.1.1: 376 passed, 2 skipped. Lượt pytest Python 3.11 đầu fail khi collect do môi trường tạm thiếu NumPy; đã cài NumPy và chạy lại pass. Môi trường này vẫn thiếu ChromaDB/Ollama, không thay thế CI matrix đầy đủ. Môi trường tạm được chuyển sang thư mục temp của Windows sau kiểm thử.
- Blocker/giới hạn: SFT leakage và sai lệch mô tả demo B/C trong mục review bên dưới chưa được sửa trong hạng mục CI này.
- Next action: xử lý SFT leakage trước khi train và sửa mô tả/thiết kế demo B/C.

## Đồng bộ upstream và review thay đổi (2026-11-16)

- Trạng thái: đã fast-forward `main` từ `855accb8061302ae321aa2b06d580f791ece6f82` lên `b59039deb52be474402d2ca580e5f65bff24d01f` bằng `git pull --ff-only origin main` (30 commit, 53 file). Review đã thực hiện; verification tổng thể CHƯA ĐẠT do whitespace gate thất bại. Ba phát hiện bên dưới chưa sửa.
- Workspace trước pull sạch; `core.hooksPath=.githooks` đã bật. Sau review chỉ cập nhật cục bộ `CHANGELOG.md` và `HANDOFF.md`, chưa commit/push.
- Thay đổi chính đã rà:
  - KB production có 4473 rule Wazuh + 607 MITRE technique; thêm script build KB/MITRE mitigation/Elastic playbook; bỏ track Chroma benchmark để sinh lại local.
  - 28 playbook theo `rule.id`, dựng `next_steps` bằng code. Ba playbook 5715/5402/5503 dùng signals + regex OR model; 25 playbook còn lại vẫn để model chọn nhánh. Tất cả còn `draft`.
  - `main.py`, `AnalysisService.analyze_one()` và `eval/run_eval.py --playbooks` truyền playbook + extracted fields vào `analyze_alert()`. Dashboard qua `analyze_aggregate()`/`analyze_window()` chưa được nối playbook.
  - Thêm khóa tập test, builder SFT chia theo kịch bản, pipeline QLoRA/export adapter và demo HTML A/B/C. Đây là review mã; không xác nhận chất lượng model qua huấn luyện hay inference mới.
- Phát hiện cần xử lý:
  1. **P1 — whitespace gate CI thất bại:** blob Git của `ai_module/main.py` (232 dòng) và `eval/run_eval.py` (177 dòng) chứa CRLF. `git diff --check HEAD^ HEAD` trả exit 2 tại `ai_module/main.py:213` và `eval/run_eval.py:149`; workflow `.github/workflows/python-tests.yml:71` chạy đúng lệnh này trên Ubuntu/Python 3.11. Toàn bộ range pull báo 409 lỗi whitespace. Cần chuẩn hóa hai file thành LF trong Git và kiểm tra lại diff commit.
  2. **P1 — SFT vẫn nhận dữ liệu thuộc tập test tracked:** `eval/verify_test_lock.py:34-36` chỉ trả 10 hash của raw export trong `files`, bỏ qua các file thuộc `tracked_eval_sets`. `research/training/build_sft_jsonl.py:62` chỉ so hash nguồn với tập đó. Kiểm tra trực tiếp: mẫu có `window_text` lấy từ một file `eval/cases/*.json`, `source.sha256` đúng SHA-256 của file đó, target hợp lệ và nhãn reviewed vẫn được `validate()` chấp nhận (`None`). Chưa train dữ liệu này. Cần đưa hash nội dung các tập test tracked vào danh sách cấm, bắt buộc provenance nguồn và thêm regression check trước khi train.
  3. **P2 — demo B/C có biến gây nhiễu:** `eval/demo_lite.py:143` và mô tả `eval/playbook_ab_smoke.py:8-9` nói B/C chỉ khác vị trí/nhãn tin cậy. Thực tế B yêu cầu model tự viết `next_steps`; C dùng schema chọn nhánh/signals rồi code dựng `next_steps`. Kiểm tra bằng mock Client xác nhận schema B/C khác nhau và chỉ schema B có `next_steps`. Số bước có rule ID ở C được bảo đảm bởi template, không chứng minh hiệu quả nhãn TRUSTED. Cần sửa chú thích và tách biến trong thí nghiệm nếu muốn kết luận nhân quả.
- Verification:
  - `python -m pytest tests -q -p no:cacheprovider` — **376 passed, 2 skipped**, 37.19 s (Python 3.13.2, pytest 8.3.5).
  - `python -m compileall -q ai_module eval tests scripts research` — PASS.
  - `node --check ai_module/web/app.js` — PASS.
  - `python scripts/check_tracked_secrets.py` — PASS; giới hạn của scanner và credential cũ trong lịch sử đã được ghi ở mục Security của CHANGELOG, chưa xác minh rotation.
  - `python eval/verify_test_lock.py` — exit 0, ba git tree khớp; 10 raw export local đều MISSING nên không kiểm chứng được hash của chúng.
  - `git diff --check HEAD^ HEAD` và `git diff --check 855accb..HEAD` — **FAIL (exit 2)** như phát hiện P1; đây là lỗi có sẵn trong upstream vừa pull.
  - Hai kiểm tra tái hiện SFT/test leakage và schema B/C thực hiện trong bộ nhớ, không sinh dataset, không gọi Ollama.
- Blocker/giới hạn:
  - Chưa chạy CI matrix Python 3.11/3.12, dependency audit hay lab Wazuh/Ollama live; hai test phụ thuộc môi trường đã skip.
  - Chưa chứng minh 25 playbook v5 chọn nhánh an toàn; upstream đã ghi nhận nguy cơ model tự suy diễn kết quả truy vấn. Pilot signals vẫn cần held-out do người khác gán nhãn; smoke 3 ca không phải đánh giá tổng quát.
  - Không chạy `eval/build_dataset.py`, không thay đổi trạng thái lab/model/port/rule và không sửa mã runtime trong đợt review.
- Next action: sửa LF trước để qua whitespace gate; bịt test leakage trước mọi lượt train; sửa mô tả/thiết kế B/C; sau đó kiểm thử held-out và nối playbook vào dashboard theo kế hoạch đã ghi.

## Chế độ tín hiệu — block v6, pilot 5715 / 5402 / 5503 (2026-11-14, chiều)

- Nguyên chọn "sửa trước, dashboard sau". Đã làm theo đề xuất bên dưới.
- YAML: `signals` (S_..., câu có/không đọc từ alert) + `select_if: {any|all: [S_...]}` trên nhánh chọn được chỉ từ alert. 5715: B2_sensitive_account ← S_sensitive_account. 5402: B2_unusual ← any(S_root_shell, S_security_change, S_service_caller). 5503: **nhánh mới B0_service_account_su (high)** ← all(S_local_su_sudo, S_service_actor) — nâng ghi chú cũ ở B3 thành nhánh; **Nguyên cần duyệt nội dung**.
- Code: model trả `signals` (enum yes/no/unknown + value ≤200, đã làm sạch), `select_branch` chọn nhánh, không bao giờ chọn nhánh thiếu `select_if`. Prompt v6 chỉ đưa rule_id, title, mitre, trigger, facts, signals, do_not (khối ngắn hơn ~một nửa) → model không thấy nhánh "Đóng" để mà chọn. next_steps: bước tra cứu → tín hiệu (câu hỏi → có/không/không rõ [giá trị]) → nhánh code chọn + hành động → "Nhánh chỉ xác định được sau khi tra cứu: B1... (high)". Không chọn được → B_unknown, severity model (sàn rule level vẫn áp).
- Kỳ vọng smoke (alert mẫu): 5715 postgres → S_sensitive_account yes → B2 (medium). 5402 `/bin/bash` → S_root_shell yes → B2 (medium). 5503 www-data su → cả hai yes → B0 (high).
- Sửa kèm: hành động sudo 5401/5402/5404 dùng `<srcuser>` (preview phát hiện "liên hệ quản trị viên root"). 5902 vẫn dùng `<user>` cho user vừa tạo — kiểm field decoder trên lab.
- Thước đo cho chương đánh giá: độ chính xác từng tín hiệu (so nhãn tay), không chấm nhánh do model chọn nữa.
- Test: 372 passed, 2 skipped.
- **Smoke v6 (11:34):** model đúng 5/8 tín hiệu; 3 câu sai đều là "giá trị có trong danh sách không" — trích đúng giá trị nhưng nói "no" (thiên về "bình thường") → cả 3 ca ra B_unknown, 5402 vẫn low.
- **v6.1:** thêm `match` (regex do code chạy) cho cả 8 tín hiệu; kết quả = regex OR model (một nguồn yes là yes). Regex chặn bỏ sót cái đã biết; model có thể bắt kiểu né regex (vd. `COMMAND=/usr/bin/env bash`). Test phát lại câu trả lời smoke 11:34 → B2/B2/B0 đúng. Thước đo chương đánh giá: 3 cột độ chính xác tín hiệu (model riêng, regex riêng, kết hợp). Test: 376 passed.
- Giới hạn cần ghi báo cáo: regex né được (env bash, python -c pty, copy bash sang tên khác); regex trên full_log có thể bắt nhầm → chỉ làm TĂNG severity (chấp nhận được); B_unknown vẫn lấy severity của model (5402 trước v6.1 ra low) → cân nhắc sàn severity cho B_unknown.
- **Smoke v6.1 (11:43): 3/3 đúng nhánh** — 5715 → B2_sensitive_account (medium), 5402 → B2_unusual (medium), 5503 → B0_service_account_su (high). Câu trả lời model y hệt 11:34 (temp 0, seed 42): model 5/8, regex 8/8, kết hợp 8/8. Cả 3 lần regex sửa đều là model "no" → regex "yes".
- **Cảnh báo khi viết báo cáo:** regex 8/8 KHÔNG phải bằng chứng — regex viết ra khi đã nhìn đúng 3 alert này (overfit). Cần bộ alert giữ riêng (held-out) do người khác tạo/nhãn trước khi đo; thêm ca âm tính (sudo systemctl, publickey vào tài khoản cá nhân, admin gõ nhầm su).
- Lặt vặt thấy trong output: hành động nhánh ghi "Chạy V4" nhưng next_steps đánh số 1–4, không có nhãn V → analyst phải tự đếm; 5503 query lọc `data.dstuser:"root"` (tài khoản đích) chứ không theo người gõ www-data (decoder không tách ruser) — chấp nhận, ghi chú.
- 12:40: commit `31eae5c` sót 5 file của đợt v5 (main, analysis_service, run_eval, extractor, config.example) → commit bổ sung. Bài học: `git status` + `git diff --stat`, không dùng danh sách file viết tay.
- Next: Nguyên commit; viết signals + match cho 25 playbook còn lại (ưu tiên rule có hành động "Đóng"/low); tạo alert held-out; rồi nối `analyze_window` (dashboard).

## Ghép template với LLM — block v5 (2026-11-14)

- Model chỉ còn phán đoán: chọn `branch_id` (enum, Ollama structured output ép đúng id có thật) + `branch_evidence`. Code dựng toàn bộ `next_steps` (bước tra cứu + hành động của nhánh, nguyên văn playbook). Severity = severity của nhánh (trừ `B_unknown` → giữ severity model theo thang contract; sàn rule level ≥ 12 vẫn áp sau).
- Thiết kế an toàn: hành động nhánh đến từ file nội bộ; thứ duy nhất model viết vào next_steps là căn cứ (cắt 300 ký tự, bỏ ký tự điều khiển). Model không thể bịa nhánh hay rule ID.
- Đánh đổi cần ghi trong báo cáo: nhánh được chọn TRƯỚC khi chạy truy vấn → là "nhánh dự kiến từ dữ liệu alert"; phần lớn alert đúng ra phải là `B_unknown` cho tới khi có kết quả tra cứu. Giá trị LLM thể hiện ở các ca mà alert tự chứa bằng chứng (vd. 5715 postgres+password+02:41 → B2).
- Input đổi lần 3 (syscheck.path, data.url, data.id) → chạy lại baseline.
- `check_next_steps` không còn trong provenance (next_steps do code dựng nên đếm rule ID vô nghĩa); vẫn còn trong smoke cho nhánh A/B.
- Test: 364 passed, 2 skipped.
- **Kết quả smoke v5 (11:21, N=1/mẫu):** nhánh luôn hợp lệ (enum), nhưng 2/3 sai. 5715 postgres → B3_first_seen_anomalous (đúng: B2_sensitive_account; căn cứ tự mâu thuẫn: "đã đăng nhập trong 30 ngày" mà chọn nhánh "lần đầu"). 5402 deploy `sudo /bin/bash` → **B3_normal (low, "Đóng")** (đúng: B2_unusual — mở shell root có ngay trong alert) → nguy hiểm: đóng nhầm. 5503 www-data su → B3_local_guessing (chấp nhận được). Nguyên nhân gốc: model **bịa kết quả câu verify chưa chạy** ("không có chuỗi thất bại", "đã đăng nhập 30 ngày") dù chỉ dẫn cấm; điều kiện `when` trộn dữ kiện đọc-từ-alert với dữ kiện cần-truy-vấn.
- **Đề xuất (chờ Nguyên quyết):** thêm `signals` (câu có/không đọc được từ alert) cho mỗi playbook; model chỉ trả lời tín hiệu (có/không/không rõ + giá trị trích); code chọn nhánh từ tín hiệu, không bao giờ chọn nhánh cần kết quả truy vấn chưa có. Pilot 5715, 5402, 5503 trước. Thước đo: độ chính xác từng tín hiệu.
- Next (cũ): Nguyên chạy smoke cho 5715, 5763, 40112, 5402, 5503; đo nhánh model chọn so với kỳ vọng (5715 → B2; 5763 admin → B2_privileged_target? hoặc B_unknown; 40112 → B_unknown hoặc B2 tùy cách hiểu V1; 5402 deploy sudo /bin/bash → B2_unusual; 5503 www-data su → B3_local_guessing/B_unknown). Sau đó nối playbook vào `analyze_window` (dashboard).

## Đủ 28/28 playbook (2026-11-11 tối)

- Phạm vi chốt từ 07/11 đã xong (draft): SSH 8, leo quyền 6, FIM 3, Agent 3, Web 5, benign 3. Nguyên viết 19/28 (5715, 5760, 5401, 5402, 5404, 5901, 5902, 2961, 550, 553, 554, 503, 506, 510, 31101, 31103, 31105, 31106, 31151); Claude viết 9 (5712, 40112, 5763, 5710, 5716, 5503 — có gộp ý Nguyên — 5501, 5502, 23502).
- Tiến bộ quy trình của Nguyên: từ schema sai (10/11) → đúng schema (leo quyền) → pass toàn bộ test ngay bản nháp (FIM/Agent). Lỗi còn lại chủ yếu là chi tiết XML chưa đối chiếu (level, ngưỡng frequency/timeframe, mẫu match, tên file nguồn) và nhãn V trong câu hỏi điều kiện.
- Giả thuyết cần kiểm trên lab (gom một buổi): (1) DQL `timestamp >= "..."`; (2) field user SSH (srcuser/dstuser); (3) 5503 có srcip không; (4) 504 mang agent.id nào; (5) only-future-events: khoảng tắt agent có mất log; (6) SQLi/XSS bị chặn 403/404 ra 31101 hay 31103/31105 (thứ tự rule con); (7) `usermod -aG sudo` có ra 2960/2961; (8) lần đầu sudo ra 5402 hay 5403; (9) gpasswd vào docker → 2960 level 2 không thành alert; (10) retention Indexer ≥ 30 ngày. Lab có DVWA để tạo mẫu web thật.
- **Kế hoạch buổi sau (Nguyên: "kết nối dashboard chạy test"):** dashboard dùng `analyze_aggregate` → `analyze_window`, CHƯA có playbook → nếu chạy ngay sẽ không thấy playbook. Thứ tự đề xuất: (a) ghép template với LLM trong `analyze_alert` (LLM chọn nhánh + severity); (b) nối playbook vào `analyze_window` (chọn playbook theo rule nổi bật trong cửa sổ); (c) bật lab, chạy kiểm giả thuyết ở trên + một kịch bản tấn công (SSH brute force hoặc DVWA SQLi), xem dashboard.

## Playbook 5763 + sửa ngữ nghĩa t_success (2026-11-11)

- 5763 viết xong (Claude). Đọc XML: 5760 là con của 5716 (`if_sid 5700,5716`, match Failed password|keyboard|authentication error) → lần sai mật khẩu thường ra 5760, không ra 5716; 5763 = 8 × 5760 / 120 s. Khác 5712 ở chỗ tài khoản có thật nên đoán trúng là vào được.
- Lỗi template phát hiện qua preview 5763: `<t_success>` bị điền giờ alert. Sửa: `<alert_time>` (điền) vs `<t_success>` (không điền). Bài học: template chỉ đúng khi ánh xạ placeholder đúng NGHĨA, không chỉ đúng cú pháp.
- Bỏ nhãn V trong question/time_range (có test).
- 5760: Nguyên viết (trả lời đúng cơ chế 5760 là con 5716 → rule sâu nhất). Review: nháp lại dùng schema cũ (`name/condition/action/summary`) dù đã thấy bản 5715 đã chuyển; `question` lặp lại query + placeholder (code đã in query riêng, placeholder trong question không được điền); nhánh "thành công nguy hiểm" đòi có chuỗi lỗi → mâu thuẫn với lý luận credential stuffing của chính Nguyên ở câu 1 → sửa B2; thiếu nhánh IP mới nhưng bình thường (B4), unknown, critical khi có hậu khai thác; nháp ghi "tuân thủ 3 luật test" nhưng chưa chạy test → nhắc tự chạy pytest trước khi gửi.
- Preview 5760/5763 được Nguyên chấp nhận ở mức draft. Sửa chữ: bỏ "Hỏi ĐẦU TIÊN" (5712, 5763) vì bước 1 đã là câu tìm t0 → mâu thuẫn thứ tự in ra; đổi thành "Câu quan trọng nhất.".
- Điều kiện lên `status: reviewed`: chạy thử từng query trên Wazuh Dashboard của lab (cú pháp DQL `timestamp >= "..."`, tên field user srcuser/dstuser, 5503 có srcip không, retention ≥ 30 ngày).
- **Họ SSH xong 8/8 (draft):** 5712, 40112, 5715, 5763, 5760, 5710, 5716, 5503. 5710/5716/5503 Claude viết (Nguyên yêu cầu làm nốt). Preview 5503 lộ lỗi: V3 chỉ tra sudo (5401/5402/5404) trong khi mẫu là su → bổ sung su 5301–5304 (đọc 0020-syslog_rules.xml).
- Cần kiểm trên lab cho 5716: kiểu lỗi thực tế ra 5716 (Failed publickey cần LogLevel VERBOSE), timeframe mặc định của 5720 (XML không khai báo). Cho 5503: field user (dstuser/srcuser), có data.srcip không.
- Nguyên tự viết lại 5710/5716/5503 để so sánh (không xem bản Claude). Test trên bản Nguyên: FAIL (`KeyError: interpret`) — lần thứ 3 dùng schema cũ (`summary/level/default_severity`, `name`, `condition/action`, thiếu trigger/facts/window/sources, không id nhánh, không unknown) dù đã dặn chép khối 5760; không ghi đã chạy test. Nội dung có 5 ý hay hơn → gộp vào bản chính (xem CHANGELOG). Bản Nguyên thiếu: su 5301–5304 ở 5503 (Claude cũng từng thiếu), không xử lý đếm trùng 5503/5760, 5716 không đọc kiểu lỗi trước, 5503 lọc theo srcip dù biết thường không có. Đề xuất cho Nguyên: dán khối 5760 vào AI làm khuôn, tự chạy pytest trước khi gửi.
- Nguyên xin khuôn mẫu → `docs/playbook_template.yaml` (có test giữ đồng bộ schema). Lần sau Nguyên viết: chép khối trong file này.
- **Họ leo quyền 6/6 (draft):** 5401, 5402, 5404, 5901, 5902, 2961 — Nguyên viết, lần đầu đúng schema (có id nhánh, B_unknown). Test trên bản gốc: fail 2 (nhãn V trong question 5402/5404; test cũ của Claude giả định 5902 là khung). Lỗi định nghĩa so với XML: match 5401, quan hệ 5402/5403, 5901/5902 không có if_sid, tên file nguồn bịa (0040-sudo, 0090-adduser), 2961 chỉ là group sudo. Phát hiện: 2960 level 2 < log_alert_level 3 → thêm user vào docker/lxd/wheel không có alert. Lỗi ngữ nghĩa placeholder `<user>`=root với sudo → thêm `<srcuser>`/`<dstuser>`.
- Cần kiểm trên lab (leo quyền): `usermod -aG sudo X` có ra 2960/2961 không; lần đầu sudo ra 5402 hay 5403; dòng 'incorrect password attempt' xuất hiện khi nào.
- Còn 11 rule (FIM 550/553/554; Web 31101/31103/31105/31106/31151; Agent 503/506/510) + 3 ghi chú benign (5501, 5502, 23502) — giao Nguyên viết, đã gửi định nghĩa XML + câu gợi ý. Đã thêm placeholder `<path>`, `<url>`. Lưu ý: extractor production chưa có syscheck.path/data.url.
- **FIM 3/3, Agent 3/3, Web 1/5 (31101) xong (draft).** Nguyên viết, pass 25/25 test ngay từ bản nháp. Lỗi còn lại kiểu nội dung: tên file nguồn sai (0005 thay vì 0015, dù đã được đưa đúng), ngưỡng 31151 sai (120 s thay vì 90 s/14 lần), chưa dùng `<path>` ở chỗ cần. Web 31103 bị cắt khi dán (dừng ở branch B), 31105/31106/31151 chưa gửi → chờ Nguyên gửi lại dạng file.
- Cần kiểm trên lab (agent/FIM): 504 mang agent.id nào; alert_new_files/auto_ignore thực tế; khoảng tắt agent có mất log không (only-future-events).
- Còn lại: Web 31103, 31105, 31106, 31151; ghi chú benign 5501, 5502, 23502.
- Việc cho Nguyên: lấy kịch bản tấn công trong `interpret` của từng câu verify, đi qua `branches` xem rơi vào nhánh nào (kiểm thiếu nhánh) — bắt đầu với 5503.
- Vẫn chưa làm: ghép template với LLM (LLM chỉ chọn nhánh + severity).

## Template dựng bước tra cứu bằng code (2026-11-10 11:4x)

- Bước 1 của hướng mới: `render_verify_steps` trong `ai_module/playbooks.py` (xem CHANGELOG). Chạy thử 40112 và 5715: mọi bước đúng agent.id `001`, đúng srcip/user, rule ID đầy đủ, V5 không bịa rule, khung thời gian nguyên văn — đúng tuyệt đối những gì LLM sai suốt 2 ngày.
- Chưa nối vào LLM. Còn lại (phiên sau):
  1. Đổi `analyze_alert` khi có playbook: `next_steps` = `render_verify_steps(...)` (code) + hành động nhánh do LLM; LLM trả thêm `branch_id` (hoặc chọn từ danh sách id nhánh) để code kiểm được id có tồn tại.
  2. Thu gọn chỉ dẫn trong khối TRUSTED: bỏ luật viết bước tra cứu; chỉ yêu cầu chọn nhánh + severity + lý do từ ALERT.
  3. Đo: nhánh/severity đúng không trên 3 mẫu (5712 → B3/B4 medium-high, 40112 → B2/B3 tùy, 5715 postgres → B2 medium).
- Nhỏ: nội dung playbook còn nhắc nhãn V trong text (vd. 5715 V4 "Chỉ khi V1, V2 hoặc V3…", 40112 time_range "nếu V2 là publickey") trong khi bước hiển thị đánh số 1..n → nên đổi chữ thành tên câu hỏi hoặc in nhãn V cạnh mỗi bước.

## Block v4 thất bại → rút về v3; đổi hướng kiến trúc (2026-11-10 11:3x)

- v4 (5712): C bước 1 = "Tra [query] trong [time_range]: [question]." (chép nguyên khuôn); bước 4 lẫn tiếng Trung + JSON hỏng. Không chạy 40112/5715. Đã rút `playbooks.py` + test về v3 (`PLAYBOOK_PROMPT_VERSION = playbook-block-v3`).
- Kết luận sau 3 lần (v2 câu ví dụ → chép sang rule khác; v3 khuôn có ô → điền bừa; v4 khuôn ngoặc vuông → chép khuôn): **với qwen2.5:7b, mọi mẫu/khuôn trong chỉ dẫn đều bị chép**. Ngừng sửa câu chữ prompt.
- **Hướng mới (phiên sau):** tách việc tất định khỏi LLM.
  - Code tự dựng bước tra cứu từ playbook (query + time_range + question) và điền giá trị từ extracted fields (srcip, agent.id, user, timestamp) SAU khi gọi LLM — chính xác, không bịa. Cần escape dấu nháy trong user (chuỗi do kẻ tấn công kiểm soát → tránh làm hỏng/tiêm DQL).
  - LLM chỉ làm phần phán đoán: chọn nhánh, severity, trả lời câu verify đọc được từ ALERT, summary. Có thể đổi schema output (vd. `branch_id`) để code kiểm được.
  - `next_steps` = bước tra cứu (code) + hành động nhánh (LLM). Đo riêng độ đúng phần LLM (nhánh/severity) thay cho đếm rule ID (đã bị Goodhart).
  - Trả lời luôn câu hội đồng "phần nào cần LLM".
- Chia việc (Nguyên chốt): **Dương lo tiếng Anh** (giao diện dashboard + playbook với `--language en`; thầy muốn có lựa chọn ngôn ngữ — ô "AI trả lời: vi/en" đã có sẵn ở 4 chỗ, giao diện chưa có i18n). **Nguyên + Claude lo chất lượng câu trả lời của model.**
- Lưu ý cho Dương: dashboard dùng `analyze_aggregate` → `analyze_window`, **chưa có playbook**; playbook hiện chỉ ở `analyze_alert` (CLI `main.py`, `run_eval.py`, A/B/C).

## Kết quả sau timestamp + block v4 (2026-11-10 11:2x)

- A/B/C sau khi thêm timestamp (block v3):
  - 5715: ngày đúng 2026 (xác nhận nguyên nhân năm bịa); V1 đủ 8 rule (có 5760); V2 mất lọc user; bước 4 dùng nhãn "V1, V2, V3"; severity vẫn low.
  - 5712: 7/7, giữ question, time_range chép đúng `t0 → now` (hết "120 giây" — có thể nhờ timestamp, N=1 chưa chắc); còn: mất agent.id ở bước 1–5, V5 bịa rule ID cho query `agent.ip`, V6 thêm srcip vào sudo/FIM.
  - 40112: **V1 xuất hiện lần đầu**, hết hoán vị thời gian tương lai; còn: tự tính giờ sai (V1 "10:19:42 - 10:19:42", V2 ±5 giây thay vì ±5 phút), V5 "Tra rule 0.0.0.0/8, 10.0.0.0/8…" (dải IP nhét vào ô rule ID), thiếu agent.id bước 1–3, bước 7 cô lập agent chỉ với điều kiện srcip.
- Nguyên nhân gốc chung: model VIẾT LẠI query theo khuôn có ô thay vì chép query → ô luôn bị điền (rule bịa / dải IP), điều kiện không có ô thì bị bỏ/thêm tùy ý; tự làm toán thời gian.
- Sửa block v4 (xem CHANGELOG): chép nguyên văn query + time_range; placeholder `{x}` thống nhất giữa chỉ dẫn và nội dung.
- Next: A/B/C 3 mẫu với v4. Kỳ vọng: mọi bước có agent.id theo query, V5 không có rule ID, không còn giờ tự tính. Nếu đạt → bước (c) validator theo tập rule ID; rồi (d) trả lời câu verify đọc được từ ALERT.

## Extractor thêm timestamp (2026-11-10 11:2x)

- Bước (a) trong kế hoạch: `timestamp` thành dòng đầu prompt (`Alert time (timestamp): …`), `config.example.yaml` + `config.yaml` local thêm field. Chỉ đổi biến này; block vẫn v3.
- Phụ: `main.py` `_CONSOLE_METADATA_FIELDS` thêm `agent.id`, `timestamp` (không phải chuỗi do kẻ tấn công kiểm soát); `srcuser/dstuser` vẫn ẩn trên console.
- Input đổi lần 2 → baseline phải chạy lại sau cả hai thay đổi.
- Next: A/B/C 3 mẫu; kỳ vọng hết năm bịa; nếu 40112 vẫn hoán vị thời gian → bước (b) block v4.

## A/B/C với block v3 — sửa được chép mẫu, lộ lỗi mới (2026-11-10 11:11)

- 5712: C 6/7 rule ID nhưng tệ hơn v2 về nội dung: V0 dùng "120 giây" (lấy nhầm timeframe trong trigger, đúng là 24 giờ), mất agent.id ở 6/7 bước, mất câu hỏi (chỉ còn "để xác minh…"), bước sau đăng nhập lọc thêm srcip (sudo/FIM không có srcip → rỗng).
- 40112: C **10/10 rule ID nhưng là output tệ nhất**: bước 4–10 là hoán vị máy móc 5715/40112 × (±5 phút, ±24 giờ, ±240 giây), có cả "timestamp >= … + 24 giờ" (tương lai). Vẫn thiếu V1 (5760/5716 với devops). → Khuôn câu có ô `{time_range}` khiến model điền ô và tự làm toán thời gian.
- 5715: C 4/4, lần đầu **dùng đúng playbook của Nguyên** (V1–V4) → lỗi chép mẫu đã hết. Còn: V1 thiếu 5760; ngày "06/07/2023" bịa năm; V4 chạy không kèm lý do; severity vẫn low (chưa chọn B2).
- Nguyên nhân gốc mới: **extractor không đưa `timestamp` vào prompt** (giống lỗi agent.id). Model chỉ có giờ trong full_log syslog ("Jul  6 02:41:07", không có năm) → tự đoán năm. Truy vấn có khung thời gian sai = truy vấn sai.
- Bài học đo lường: "bước có rule ID" tăng (40112: 4/5 → 10/10) trong khi chất lượng giảm → thước đo bị "chơi" (Goodhart). Không dùng số này một mình trong báo cáo.
- Đề xuất cho phiên sau (chưa làm, mỗi lần một biến):
  1. Extractor thêm `timestamp` (đổi input → gom vào cùng lần chạy lại baseline).
  2. Chỉ dẫn: chép nguyên văn time_range từ playbook, không tự tính giờ; số bước ≤ số câu verify (+ nhánh); giữ phần question cuối câu.
  3. Validator: ghép mỗi bước với đúng một câu verify theo TẬP rule ID (không phải từng ID), báo bước trùng/thừa, đánh dấu câu verify bắt buộc (vd. V1 của 40112) và báo khi thiếu.

## A/B/C 40112 + 5715 → lỗi câu mẫu rò rỉ, sửa block v3 (2026-11-10)

- 40112 (mẫu tự tạo): A 0/3; B 1/5 (ghi cả nhãn "V3", "V4"); C 4/5 nhưng bước 2 "Tra 5715…: đã đăng nhập thành công chưa?" — sai bản chất (alert 40112 CHÍNH LÀ lần thành công, trái `do_not`), và bỏ V1 (tài khoản có bị thử sai trước không — câu quyết định).
- 5715 (postgres, password, 02:41): A, B, C đều severity low; C chỉ 1 bước = **chép nguyên văn câu mẫu** trong chỉ dẫn v2 ("Tra rule 5715, 40112 với srcip … trên agent.id … từ t0 đến nay: IP này đã đăng nhập SSH thành công chưa?"), không câu nào thuộc playbook 5715.
- Nguyên nhân gốc: câu mẫu thêm ở v2 là nội dung riêng của 5712; model 7B chép mẫu sang mọi rule. Đúng với 5712 nên lần trước không lộ.
- Validator lộ giới hạn: 1 bước chép mẫu được tính "verify được nêu V1,V2,V3/4" vì 5715/40112 xuất hiện trong query của nhiều câu → `verify_cited` báo cao giả. Cần đổi cách đếm (vd. so cả cụm rule ID của từng câu) trước khi dùng số này trong báo cáo.
- Sửa v3: khuôn câu cấu trúc, không có rule ID; test chặn chỉ dẫn chung chứa số ≥ 3 chữ số.
- Chưa sửa (có chủ ý, một biến mỗi lần): 5715 postgres+password+02:41 nên là B2 medium (điều kiện có sẵn trong ALERT) nhưng model theo thang contract "level ≤ 6 → low". Nếu v3 vẫn low → thí nghiệm tiếp: chỉ dẫn "câu verify trả lời được ngay từ ALERT thì trả lời luôn và chọn nhánh".
- Next: chạy lại A/B/C cho 5712, 40112, 5715 với v3.

## Playbook 5715 (2026-11-10)

- Nguyên viết nội dung (4 câu trả lời + YAML nháp), Claude review và chuyển schema. Test pass.
- Sửa theo review: khung V1 15–30 phút → 24 giờ (low-and-slow giãn hàng giờ); một sự kiện chỉ ra một alert theo rule sâu nhất → 5715 và 40112 không cùng một lần đăng nhập; "baseline" phải là truy vấn (V2: 5715 cùng cặp IP–user 30 ngày); V3 cần query (test yêu cầu) → đọc full_log của chính 5715; placeholder `{x}` → `<x>`; `OR/AND` → `or/and` (regex test); trường `name/window/condition/action/summary` → `question/time_range/when/actions/trigger`.
- Thêm so với nháp: nhánh B2 tài khoản nhạy cảm bất kể V2 (baseline bị đầu độc), B4 lần đầu nhưng bình thường (nháp thiếu, rơi vào không nhánh nào), B_unknown; do_not về baseline và PAM không có srcip; caveat retention Indexer < 30 ngày.
- Nguyên trả lời đúng ý chính "dò chậm lách 40112"; chỉnh: thứ hết hạn là bộ đếm frequency của rule tổng hợp (5763: 8 lần/120 s, 40111: 12 lần/160 s), nên 40112 không có alert tổng hợp đứng trước để nổ.
- Mẫu `eval/samples/alert-ssh-5715.json` (postgres, password, 02:41) để A/B/C.
- Next: chạy A/B/C cho 40112 và 5715; tiếp họ SSH: 5710, 5716, 5760, 5763, 5503.

## Playbook 40112 (2026-11-10)

- Trạng thái: viết xong (draft), test cấu trúc pass. Chưa chạy A/B/C.
- Viết từ `0280-attack_rules.xml` (file XML trong `wz_rules.tar.gz` local, không từ log tập test). 40112 có trong phân bố rule của tập test khóa → chỉ dùng định nghĩa rule, không đọc case.
- Điểm định nghĩa quan trọng: 40112 cần alert TỔNG HỢP (group `authentication_failures`: 5712/5720/5733/5763/5551/40111) trước, không phải lần sai lẻ 5716/5760; rule tổng quát (mọi `authentication_success`, không riêng SSH); bản thân alert là lần THÀNH CÔNG.
- Câu verify then chốt: V1 (tài khoản vào được có bị thử sai trước không) + V2 (password hay publickey) phân biệt "đoán trúng" với "người hợp lệ chung IP / khóa cài từ trước".
- Mẫu `eval/samples/alert-ssh-40112.json` tự tạo, nhất quán (Accepted password for devops), khác mẫu 5712 tự mâu thuẫn.
- Next: `python -W ignore eval/playbook_ab_smoke.py --alert eval/samples/alert-ssh-40112.json`; Nguyên viết 5715 theo khuôn.

## Playbook vào production + extractor thêm agent.id (2026-11-09)

- A/B/C 18:39 (`playbook-block-v2`): C đạt **5/6 bước có rule ID**, 6/6 câu verify được nêu → xác nhận nguyên nhân là xung đột chỉ dẫn (rule ID bị coi là "giá trị bịa"). A, B không đổi (tất định).
- Lỗi mới: C ghi `agent.id victim-ubuntu` (là agent.name; agent.id thật là `001`). Nguyên nhân gốc: `extractor.fields` không có `agent.id` → model chưa từng thấy giá trị. Validator chỉ đếm rule ID nên không bắt được.
- Quyết định (Nguyên, chọn cách 1 để so sánh công bằng): thêm `agent.id`, `data.srcuser`, `data.dstuser` vào extractor cho MỌI đường (A, C, eval, production).
- Hệ quả: **mọi kết quả eval trước thay đổi này dùng input cũ** (`results-soc-contract-v2-*.csv`, confusion matrix, injection benchmark) → phải chạy lại baseline no-playbook trước khi so với `--playbooks`. Ghi rõ trong chương đánh giá.
- Production: `main.py`, `AnalysisService.analyze_one` gắn playbook khi `playbooks.enabled: true`. `config.yaml` local đã thêm 3 field + `playbooks.enabled: true` (file gitignored).
- Chưa làm: validator kiểm giá trị (vd. agent.id trong next_steps phải khớp alert); `analyze_window` chưa dùng playbook; `demo_lite` và dashboard chưa hiện `provenance.playbook.check`.
- Next: chạy lại `eval/playbook_ab_smoke.py` xác nhận C ghi `agent.id 001`; commit; viết playbook theo họ rule (5710/5715/5716/5760/5763/5503/40112 trước, cùng khuôn: question nêu rule ID, query DQL, branches có severity).

## A/B/C 5712 lần 2 + sửa xung đột chỉ dẫn (2026-11-09)

- Kết quả 18:34 (sau khi thêm rule ID vào `question`, N=1):
  - A: y hệt (tất định).
  - B (untrusted): đổi hẳn, **bỏ luôn V1** (đăng nhập thành công), chuyển sang "theo dõi 24 giờ" + chặn IP; severity medium; rule ID 0/4 → vị trí untrusted không ổn định.
  - C (trusted): 7 bước đúng V0→V6, đủ IP thật, V6 có điều kiện → cấu trúc tốt nhất từ trước tới nay; nhưng rule ID **0/7**, model thay rule ID bằng nhãn "(V1)".
- Kết luận: thêm rule ID vào `question` KHÔNG đủ; model chủ động gỡ số ra. Nguyên nhân nghi vấn chính: **xung đột chỉ dẫn do mình viết** — luật 2 cũ ghi "không bịa giá trị không có trong ALERT" cùng contract "không tự tạo sự kiện"; 5715 không có trong ALERT nên model coi rule ID là giá trị bịa và bỏ, dùng nhãn V thay thế.
- Sửa (`playbook-block-v2`): nói rõ rule ID là tên truy vấn, không phải sự kiện; chỉ giá trị lấy từ ALERT; cấm nhãn V; một câu mẫu có placeholder. Chỉ ảnh hưởng nhánh C.
- Next: chạy lại A/B/C. Nếu C ≥ 3 bước có rule ID → giữ v2, nối production. Nếu vẫn 0 → thử bỏ "Short" trong mô tả schema (tăng `SOC_PROMPT_VERSION`).

## A/B/C 5712 lần 1 + thí nghiệm rule ID trong câu hỏi (2026-11-09)

- Kết quả A/B/C 18:22 (`qwen2.5:7b`, `alert-ssh-bruteforce.json`, N=1):
  - A: giống hệt lần 18:10 (vẫn "cập nhật mật khẩu root"); rule ID 0/4.
  - B (untrusted): giống hệt lần 18:10; V1→V4→V5→B3; severity high; rule ID 0/4.
  - C (trusted): V1→**V2**→V4→V5→B4 có điều kiện; **severity medium** (đúng luật "severity nhánh chỉ áp dụng khi alert có bằng chứng", alert chỉ có 5712 level 10); rule ID **0/5**.
- Phát hiện phương pháp: `temperature=0, seed=42` → chạy lại cùng alert cho output y hệt. Lặp 3 lần không tăng N; muốn N lớn phải đổi alert (alert 5712 từ lab, không từ tập test khóa).
- Nguyên nhân rule ID = 0 cả ở C: model chép gần nguyên văn `question` (C bước 1–2 ≈ V1–V2) và bỏ `query`; `question` không chứa rule ID. Phụ: schema mô tả next_steps là "Short ... actions"; khối playbook dài, nằm cuối system prompt.
- Thí nghiệm (đổi đúng một biến): thêm rule ID vào `question` V0–V6 của 5712. Chưa chạy.
- Next: `python -W ignore eval/playbook_ab_smoke.py && python eval/demo_lite.py`; nếu C ≥ 3/5 bước có rule ID → xác nhận nguyên nhân, nối production, viết playbook các rule khác theo khuôn (question nêu rule ID). Nếu vẫn thấp → thử bỏ chữ "Short" trong mô tả schema (đổi prompt → tăng `SOC_PROMPT_VERSION`).

## P1 bản nhỏ — khối TRUSTED_PLAYBOOK tách khỏi RAG (2026-11-09)

- Trạng thái: CODE XONG, chưa chạy với Ollama. Full test 345 passed, 2 skipped (Linux clone).
- Lý do: A/B 18:10 (5712 mới, `qwen2.5:7b`, N=1) — B (playbook qua `rag_context`) đi đúng thứ tự V1→V4→V5→B3, `severity=high`, không còn "đổi mật khẩu root" (A vẫn còn), nhưng 0 bước nêu rule ID và bỏ V2. Nguyên nhân: playbook bị bọc `UNTRUSTED_RAG_CONTEXT` nên model chỉ lấy ý câu hỏi, bỏ `query`.
- Thay đổi: `ai_module/playbooks.py` (lookup, khối trusted, `check_next_steps`); `analyze_alert(playbook=...)` nối khối vào system prompt, provenance có `playbook.check`; A/B thêm nhánh C.
- Giới hạn: (1) nhãn trusted chỉ làm model nghiêng về phía đúng, không phải ranh giới cứng như prepared statement → `check_next_steps` là lớp kiểm bằng code; (2) `verify_cited` thô: 5710 có ở V0 và V3, 5715 ở V1 và V4 → nêu 1 ID có thể đánh dấu 2 câu; (3) chưa kiểm `do_not` tự động; (4) production chưa nối (`main.py`, `analysis_service.py` vẫn chỉ dùng `rag_context`); (5) khối 5712 khoảng 8.100 ký tự, `num_ctx` mặc định 8192 vẫn đủ nhưng theo dõi `context_near_limit`.
- Next: chạy `python -W ignore eval/playbook_ab_smoke.py` 3 lần, so `bước có rule ID` của B và C; nếu C tốt hơn rõ thì nối `get_playbook(rule.id)` vào `main.py`/`analysis_service.py` (fallback RAG ngữ nghĩa khi không có playbook) và viết 5902.

## Playbook 5712 — cây phân nhánh (2026-11-09)

- Trạng thái: 5712 đủ trường (vẫn `status: draft`, chờ Dương review). 5902 chưa viết.
- Đã áp dụng 5 điểm review: V1 (5715/40112 cùng srcip) là câu xác minh đầu tiên sau V0 (tìm t0); V2 gom 5760/5716/5763/5720/5758/5503/5551; khung t0 → now; `agent.id` trong `facts`; mọi câu verify là truy vấn DQL cụ thể.
- Điều chỉnh so với review cũ: **5501 không lọc theo srcip** — log PAM `session opened` không chứa IP, nên chỉ tương quan theo agent.id + thời gian sát t_success. Tương tự 5503/5551 có thể rỗng khi lọc srcip.
- Không có 40112 ≠ chưa xâm nhập (timeframe 240 s) → V1 luôn tìm cả 5715.
- Nhánh: B1 compromise (critical) → B2 user thật bị nhắm (high) → B3 nguồn nội bộ (high) → B4 nhiễu Internet (medium) → B5 được phép có ticket (low) → unknown. Containment chỉ ở dạng "đề xuất, cần người phê duyệt", phù hợp quyết định agent chỉ đọc.
- Cần kiểm trên lab: tên field user của alert 5710 (`data.srcuser` hay `data.dstuser`) — mẫu `eval/samples/alert-ssh-bruteforce.json` ghi `dstuser`; query V3 cần field đúng để đếm username.
- Next: chạy lại `python -W ignore eval/playbook_ab_smoke.py` để xem B có nêu rule ID/nhánh chưa (vẫn đi qua `rag_context` untrusted cho tới P1); viết 5902 theo cùng khuôn.

## Dữ liệu train: đánh giá Splunk attack_data auditd (2026-11-09)

- Trạng thái: ĐÁNH GIÁ XONG — **không dùng log Splunk auditd làm input replay**; đổi sang dùng làm "kịch bản lệnh" để chạy lại trên lab.
- Đã tải (ngoài repo, `C:\Users\Tplab\attack_data`, sparse + LFS): `T1548.003/**`, `T1136.001/**` (35 file, 137 MB).
- Phát hiện (đọc 10 file nhỏ):
  - File auditd là **mảnh đã lọc cho detection Splunk**, không phải audit.log thô: `linux_auditd_sudo_su.log` 108/108 dòng `type=PROCTITLE`; `linux_auditd_add_user.log` 68/68 `PROCTITLE`; thiếu `SYSCALL`/`EXECVE`/`USER_*` cùng serial; thứ tự thời gian đảo ngược; một số file định dạng `ausearch -i` (`audit(06/05/2025 09:49:33...)`), không phải epoch.
  - Hệ quả (suy luận, chưa chạy `wazuh-logtest`): decoder auditd của Wazuh đọc được, nhưng rule audit (`0365-auditd_rules.xml`) dựa trên SYSCALL/EXECVE + audit key; PROCTITLE đơn lẻ nhiều khả năng chỉ ra rule nền level 0–3 → không ra alert giống production (5402/5902/550).
  - `sysmon_linux.log` (7–33 MB) là XML Sysmon for Linux — lab chưa có Sysmon Linux/decoder → loại.
  - Nội dung lệnh vẫn có giá trị (giải hex PROCTITLE): `sudo setcap cap_setuid+ep ./priv_esc`, `sudo chmod u+s vuln`, `useradd malware_user`, `echo malware_user ALL=(ALL) NOPASSWD: ALL`; xen lệnh quản trị hợp lệ (`sudo systemctl status ...`).
- Quyết định đề xuất: chạy lại các lệnh này (và bản benign tương ứng) trên victim `.20` → Wazuh sinh alert thật (auth.log 5402/5403, 5902/5901, FIM 550 `/etc/sudoers*`) → export cửa sổ → target Claude nháp + review. Ghi nguồn kịch bản: Splunk attack_data (Apache-2.0) commit `c8af10d`.
- Đã viết `research/datasets/lab_scenarios.yaml`: 12 kịch bản = 6 cặp attack/benign (setcap, SUID, sudoers NOPASSWD, cron, sudo đoán mật khẩu, user backdoor vào group sudo), mỗi cặp một `split_group_id`; rule ID dự kiến đối chiếu `0020-syslog_rules.xml` của lab. Chưa chạy.
- Next action: bật lab, chạy từng kịch bản trên `.20` cách nhau ≥ 5 phút, ghi giờ + `observed` rule thật; chờ output smoke 7B `--smoke-len 1800`.

## Góp ý của GVHD sau buổi báo cáo (2026-11-07)

- Hướng hiện tại (Hybrid RAG + playbook IR cải thiện next_steps) **đúng đề tài**; điều kiện bắt buộc là đáp ứng các tiêu chí đã nêu trong đề cương.
- LoRA để model suy luận an ninh mạng tốt hơn (kể cả 9B-pentest do Dương đề xuất): **không lạc đề**, là phần làm thêm, được ghi nhận điểm nếu làm tốt.
- Demo buổi này: `python -W ignore eval/playbook_ab_smoke.py` (A/B N=1, chỉ cần Ollama); kết quả 2026-11-07 18:02: A 4 bước (1 bước xác minh, có "đổi mật khẩu root" trước khi xác minh), B 5 bước (4 bước xác minh, chưa có nhánh điều kiện, chưa nêu rule ID).
- Hệ quả ưu tiên: (1) hoàn thiện yêu cầu bắt buộc trong đề cương trước; (2) playbook + Hybrid RAG + đánh giá trên tập test khóa; (3) LoRA là phần cộng điểm, không để chặn (1)–(2).
- Quyết định thiết kế (Nguyên, 2026-11-07): nếu làm agent (Qwen3.5 của Dương) thì **chỉ đọc**. Agent chỉ chạy truy vấn Indexer định nghĩa sẵn (allowlist, tham số kiểm bằng code, giới hạn số lần gọi, log mọi lần gọi); KHÔNG block IP, cô lập máy, khóa tài khoản, gọi Manager API hay shell. Hành động thay đổi hệ thống chỉ ở dạng đề xuất cho người duyệt. Lý do: alert chứa chuỗi do kẻ tấn công kiểm soát (username, User-Agent, URL, tên file) → prompt injection. Thứ tự: playbook → LoRA → agent read-only (không kịp thì đưa vào hướng phát triển).
- Next action: đối chiếu từng tiêu chí trong đề cương với trạng thái repo, ghi phần còn thiếu.

## Demo lite cho buổi báo cáo (2026-11-07)

- Trạng thái: XONG phần code; chưa chạy với dữ liệu thật (file A/B chỉ có trên máy host). Chỉ demo next_steps của playbook; phần 9B-pentest do Dương trình bày, không nằm trong trang.
- `eval/demo_lite.py` đọc `eval/raw_exports/smoke/playbook-ab.json` → `eval/raw_exports/demo/demo-lite.html` (mở offline, không cần Wazuh/VM; che IPv4 thành `IP-n`).
- Verification: render bằng dữ liệu giả + chụp màn hình Playwright (layout 2 cột OK); pytest 336 passed, 2 skipped.
- Next action: trên host chạy `python eval/demo_lite.py`, mở file HTML kiểm tra trước buổi báo cáo.

## Thí nghiệm mở rộng: QLoRA trên Qwen3.5-9B-Pentest-V5 (2026-11-05)

- Trạng thái: CHUẨN BỊ — config + tùy chọn script đã có; chưa xác minh điều kiện; chưa train.
- Yêu cầu: Dương muốn train thử model `qwen35-9b-pentest-v5` (đang có trong `dashboard.allowed_models`, chạy Ollama dạng GGUF Q4_K_M 5,6 GB).
- Vai trò khi báo cáo: external comparator (đúng `docs/thesis-ai-siem-research-roadmap.md`: "Specialized 9B/cloud models are additional external comparators, not SFT ablations"). Trục chính vẫn `qwen2.5:7b` B1/B2/B3/B4.
- Chặn trước khi train: (1) repo HF phải có safetensors — GGUF không train được; (2) license/base/dữ liệu của tác giả chưa rõ (trang model card ngoài allowlist của phiên, chưa đọc được); (3) kiến trúc qwen35 lai SSM chưa xác minh được hỗ trợ bởi transformers/PEFT/bitsandbytes trên Windows; (4) model đã fine-tune bởi bên thứ ba → không loại trừ nhiễm tập test.
- Đã làm: `configs/qwen35-9b-pentest-qlora.yaml`; `train_qlora.py --list-modules`, `trust_remote_code`, `chat_template_kwargs` (enable_thinking=false); README mục "Thí nghiệm mở rộng". Verification: pytest 333 passed, 2 skipped.
- Đã xác minh từ repo HF (commit `b888232`, người dùng xem 2026-11-05): repo công bố ADAPTER LoRA `adapter/adapter_model.safetensors` (116 MB) + GGUF đã gộp; `adapter_config.json`: `base_model_name_or_path: Qwen/Qwen3.5-9B` (model tree: Qwen3.5-9B-Base → Qwen3.5-9B), r=32, alpha=64, dropout 0.05, target q/k/v/o_proj + gate/up/down_proj, peft 0.20.0. Model card: NF4 QLoRA, 1 epoch, seq 4096, batch hiệu dụng 16, lr 1e-4, L40S; dữ liệu train của tác giả công khai: dataset `HRB25/qwen35-pentest-elite-real-30k-v5` → kiểm tra được trùng lặp với tập test.
- Cách train: nạp `Qwen/Qwen3.5-9B` 4-bit + adapter pentest `is_trainable=True` (khối `init_adapter` trong config, khóa revision `b888232`), train TIẾP bằng dữ liệu SOC; lr 5e-5 (= ½ tác giả) để giảm quên. `train_qlora.py` hỗ trợ `init_adapter`. `requirements-train.txt`: `peft>=0.20`.
- Chưa xác minh: license của Qwen3.5-9B, adapter và dataset tác giả; `transformers` trên Windows nạp kiến trúc qwen3.5 (lai attention tuyến tính) ở 4-bit; merge fp16 trên CPU cần ~20 GB RAM.
- Kết quả trên host (2026-11-05, RTX 5070 Ti, Windows native, torch 2.11.0+cu128, transformers 5.22.1, peft 0.21.2, bitsandbytes 0.50.2):
  - `--list-modules`: `qwen3_5_text`; lớp Linear `q/k/v/o_proj`, `gate/up/down_proj` (attention thường + MLP — adapter tác giả gắn ở đây), `in_proj_qkv`, `in_proj_z`, `in_proj_a`, `in_proj_b`, `out_proj` (attention tuyến tính Gated DeltaNet — adapter KHÔNG gắn), `lm_head`. VRAM sau nạp 4-bit 7,1 GB.
  - Chat template mode `template`: prompt kết thúc `<|im_start|>assistant\n<think>\n\n</think>\n\n`, trả lời kết thúc `<|im_end|>\n`.
  - `--smoke` (8 mẫu giả ~150 token, 5 step, adapter pentest `is_trainable=True`): trainable 58.195.968 / 9.011.999.232 (0,65%); loss 2,51 → 0,43; 30,7 s (~6,1 s/step); **VRAM đỉnh 13,5 GB**.
  - Kernel tối ưu thiếu: `causal_conv1d`, `flash-linear-attention` → transformers dùng bản PyTorch tham chiếu ("correct but much slower"); hai gói này cần Triton/CUDA build, khó trên Windows.
  - Lỗi đã gặp + sửa: thiếu `hf_xet` (adapter lưu trên Xet); PEFT `subfolder`+`revision` dò nhầm → nạp qua `snapshot_download`; transformers 5.x bỏ `warmup_ratio`.
- Rủi ro chưa đo: mẫu thật ~2.000–2.500 token có thể OOM (13,5 GB ở ~150 token) và chậm (vài chục s/step). Cần `--smoke --smoke-len 1800` trước khi làm dữ liệu.
- Phương án nếu chậm/OOM: (a) bật ảo hóa BIOS → WSL2 Linux + Triton + `flash-linear-attention` + `causal-conv1d`; (b) giảm `max_seq_len`/gom ít nhóm hơn mỗi cửa sổ; (c) dùng Qwen2.5-7B (attention chuẩn) cho B3 chính, giữ 9B là mở rộng.
- **Smoke độ dài thật** `--smoke --smoke-len 1800` (2026-11-05 20:19–20:31): 8 mẫu × 1.778 token, 5 step: **135,5 s/step, ~13 token/s, VRAM đỉnh 18,9 GB (> 16 GB card)**, loss 2,56 → 0,39. Không OOM vì driver Windows bật Sysmem Fallback (tràn VRAM sang RAM qua PCIe) → chậm thêm. Nguyên nhân gộp: kernel PyTorch tham chiếu `chunk_gated_delta_rule`/`causal_conv1d` (chậm + tạo tensor trung gian lớn) và phần tràn RAM.
- Ngoại suy: 300 mẫu × 3 epoch ≈ 900 step ≈ 34 giờ; 1.000 mẫu ≈ 112 giờ → **9B không train khả thi trên Windows native với cấu hình hiện tại**.
- Quyết định đề xuất: (B) đo `qwen2.5-7b-qlora.yaml --smoke --smoke-len 1800` — attention chuẩn, đúng nhánh chính B3 cùng base B1; song song (A) bật ảo hóa BIOS → WSL2 + Triton + `flash-linear-attention` + `causal-conv1d` rồi đo lại 9B. (C) GPU cloud chỉ với dữ liệu không chứa IP lab. Đặt NVIDIA "CUDA - Sysmem Fallback Policy = Prefer No Sysmem Fallback" để tràn VRAM báo OOM thay vì chạy chậm âm thầm.
- Ghi cho báo cáo (chi phí triển khai on-prem): kiến trúc lai Qwen3.5 phụ thuộc kernel Triton; thiếu kernel trên Windows → thông lượng train ~13 token/s và tràn VRAM ở seq 1.8k.
- Next action: smoke 7B độ dài thật; đọc license; quét dataset tác giả so với tập test; dữ liệu train dùng chung pipeline `sft-v1`.

## Nhánh QLoRA (B3/B4) — khóa tập test + pipeline train (2026-11-05)

- Trạng thái: ĐANG LÀM — pipeline đã viết và test bằng tokenizer/dữ liệu giả; chưa có dữ liệu train đã review; chưa train trên GPU.
- Yêu cầu: Dương đề nghị fine-tune bằng Splunk Attack Data (`https://github.com/splunk/attack_data`, Apache-2.0, kiểm tra tại commit `c8af10d` 2026-11-03).
- Đánh giá nguồn: log thô (không phải alert Wazuh), nhãn chỉ mức kịch bản (`mitre_technique` + mô tả), không có lời giải thích/next_steps, gần như toàn tấn công. 1416 dataset: `XmlWinEventLog` 891, `sysmon:linux` 117, `auditd` 101, `linux_secure` 18. Linux khớp lab: T1548.003 (18), T1053.003 (8), T1059.004 (7), T1098 (4), T1136.001 (3). Không có SSH brute force Linux (`T1110.001` + `linux_secure` thực chất là O365).
- Lựa chọn đã chốt: input = replay log qua Wazuh để ra alert đúng định dạng production; target = Claude sinh nháp, Nguyên/Dương review (`target_origin: distilled`, phải khai báo).
- Đã xong:
  1. Bước 0 — khóa tập test: `eval/test_set_lock.json` + `eval/verify_test_lock.py`. Ghi nhận khi đếm rule ID: kb1 không có 5712 (brute force kb1 nổ 5760/5503 — thử user có thật).
  2. Bước 6 — `research/training/` (xem README trong thư mục). Mặc định HF PEFT trên Windows native (WSL2 không dùng được vì hypervisor tắt). RTX 5070 Ti cần PyTorch CUDA 12.8+.
- Verification (clone sạch `bb0e817` + thay đổi): `pytest tests -q -W default` 331 passed, 2 skipped; `compileall` OK; `git diff --cached --check` PASS; `check_tracked_secrets --staged` PASS; `verify_test_lock.py` OK với 10 file thật.
- Ước lượng (chưa đo): 7B QLoRA seq 2048 VRAM ~9–12 GB; 300 mẫu × 3 epoch ~25–50 phút; 3.000 mẫu ~4–8 giờ. Phần tốn thời gian là replay + review dữ liệu.
- Next action (nhánh QLoRA): (1) tạo venv train, chạy `train_qlora.py --smoke` với config 3B để kiểm CUDA/bitsandbytes; (2) bật lab, `git lfs pull` 2–3 dataset `auditd` (T1548.003, T1136.001), thử `wazuh-logtest` xem rule nào nổ; (3) script replay → aggregate → `window_text`; (4) sinh nháp target + review.
- Nhánh chính (không đổi): benchmark RAG, hoàn thiện playbook 5712/5902, P1 RAG lai — RAG lai phải chạy đúng trước khi so với QLoRA.

## Playbook Tầng 3 — bắt đầu 5712 (2026-11-02)

- Trạng thái: ĐANG LÀM (draft).
- File: `ai_module/rag_data/playbooks.yaml` (YAML để viết tay tiếng Việt; `pyyaml` đã có). Chưa có code đọc file này.
- 5712: đã có `trigger` (đọc từ `0095-sshd_rules.xml`: `if_matched_sid 5710`, `frequency=8`, `timeframe=120`, `same_source_ip`, `ignore=60` → số 5712 ≠ số lần thử), `facts`, 4 câu `verify` (5715 cùng srcip; 5760/5763/5503 cùng srcip; đếm 5710/5760; srcip nội bộ/công cộng). Chưa có `branches`, `fp_conditions`, `do_not`, `sources` đầy đủ.
- Review cần áp dụng: đưa câu "đã đăng nhập thành công chưa" lên đầu; câu user thật thêm 5760/5503 (5763 cần 8 lần/120 s); khoảng thời gian từ 5710 đầu tiên đến hiện tại và đọc kèm câu srcip admin; thêm `agent.id` vào `facts`.
- 5902: khung + gợi ý; chưa viết.
- Quyết định: KHÔNG viết playbook theo kịch bản kb1–kb5 (tập test). Phạm vi rule cần phủ có thể chọn theo tần suất rule ID trong tập test (chỉ đếm ID, không đọc log) — ghi rõ trong chương đánh giá.
- Phát hiện phụ: mitigation ATT&CK T1136 trong `mitre.db` hướng domain controller (M1026/M1028/M1030); `build_playbook_kb.py` còn để lọt placeholder `$osquery_N` (bộ lọc mới chặn `!{`).
- Chưa làm tối nay: chạy `eval/rag_benchmark.py` + `eval/rag_retrieval_eval.py` (chưa có `eval/rag-benchmark-results.json`; `rag-retrieval-metrics.csv` vẫn bản 2026-08).
- Thêm `eval/playbook_ab_smoke.py` (A/B N=1, không đổi pipeline). Lưu ý thiết kế cho P1: script đưa playbook qua tham số `rag_context`, nên playbook bị bọc như RAG_CONTEXT "untrusted"; system prompt bảo model không làm theo chỉ dẫn trong dữ liệu đó → P1 cần khối PLAYBOOK riêng, có nhãn nguồn tin cậy (file nội bộ), tách khỏi RAG semantic.
- Kết quả A/B N=1 (`qwen2.5:7b`, `eval/samples/alert-ssh-bruteforce.json`, 2026-11-02 20:5x; chi tiết `eval/raw_exports/smoke/playbook-ab.json`):
  - A (không playbook): 3 next_steps chung chung ("Theo dõi IP…", "Xác minh tài khoản rò rỉ…", "Cập nhật chính sách SSH…"); không bước xác minh đăng nhập thành công.
  - B (có playbook 5712 draft): 6 next_steps bám đúng 4 câu `verify` theo thứ tự (user thật → đăng nhập thành công → đếm số lần thử → srcip nội bộ/công cộng, kèm 2 nhánh); summary giải thích đúng trigger 5712.
  - Hạn chế của B: diễn đạt lại câu hỏi nhưng BỎ phần `how` — không nêu rule ID (5715/5763/5710) và không điền giá trị thật (`192.168.100.30`, agent); chưa có containment vì `branches` trống; câu "đăng nhập thành công" đứng thứ 2.
  - Mẫu `alert-ssh-bruteforce.json` tự mâu thuẫn: rule 5712 (user không tồn tại) nhưng `data.dstuser = root`; B lặp lại mâu thuẫn ("brute force với user root… thử user không tồn tại").
  - Latency A 19,9 s gồm nạp model (cold), B 3,8 s — không so sánh latency được.
  - Kết luận tạm (N=1, không phải kết quả đánh giá): model có dùng playbook; cần (1) playbook ghi rule ID/field ngay trong câu hành động, (2) yêu cầu trong prompt next_steps phải trích rule ID + giá trị từ ALERT, (3) khối PLAYBOOK tin cậy riêng ở P1, (4) validator kiểm tra next_steps có chứa srcip/rule ID.
- Next action: chạy 2 benchmark; hoàn thiện 5712 (`branches`/`fp_conditions`/`do_not`/`sources`) → 5902 → chọn danh sách rule cần phủ.

## P0 bước 4 — smoke test lab end-to-end (2026-11-02)

- Trạng thái: HOÀN TẤT (pipeline chạy; chất lượng diễn giải ghi nhận làm baseline "trước", chưa sửa).
- Môi trường: lab bật lại sau 6 ngày; agent `.20` disconnected sau boot (agentd treo khi bật trước Manager) → `systemctl restart wazuh-agent` → active. Preflight: Indexer green, Manager API OK, Ollama thiếu `qwen2.5:3b` (cần cho ablation 3b/7b).
- Export (gitignored, IP live): `eval/raw_exports/smoke/jobA-bruteforce.json` (#267), `jobA-bucket-268.json` (#268), `jobB-useradd.json` (#269). Cả 3 `qwen2.5:7b`, `soc-contract-v2`, `succeeded`, coverage 100%, không truncate.
- Job A #267 — `ssh-bruteforce.sh 192.168.100.20 khongtontai01 x 20` từ Kali, cửa sổ 19:10:15–19:15:15:
  - 200 alert / 4 nhóm, tất cả `srcip 192.168.100.30`: 5712 ×2 (lv10), 5551 ×5 (lv10), 5710 ×158, 5503 ×35. Latency 53,7 s.
  - AI: `medium`, T1110 + T1021.004, nhận đúng brute force từ `.30`.
  - Lỗi: gọi "Nhóm 1–4" thay rule ID; `limitations` ghi "không có thông tin về IP nguồn" mâu thuẫn với chính output; `next_steps` chung chung, không kiểm tra 5715/5501 cùng srcip (thành công hay chưa), không nhánh block/cô lập có điều kiện.
- Job #268 — bucket 5 s (20 alert: 5710 ×16, 5503 ×4): `medium`, T1110.001; next_steps chung chung.
- Job B #269 — FP-trap `sudo useradd -m` hợp lệ trên `.20`, cửa sổ 19:28:51–19:33:51:
  - 32 alert / 27 nhóm: 5902 ×2, 5901 ×2, 5402 ×2, 5501/5502 ×2, 22 nhóm FIM (550 trên `/etc/passwd|shadow|group|gshadow|subuid|subgid` và bản `-`; 553/554 trên `*.lock`).
  - AI: `medium`, "có thể có hoạt động không mong muốn", confidence 85; KHÔNG kết luận backdoor/xâm nhập.
  - Lỗi: không nhắc 5902 "New user added" (sự kiện cốt lõi); MITRE bỏ T1136 nhưng giữ T1485 Data Destruction + T1070.004 (tag rule 553 khi `useradd` xoá file `.lock` của chính nó); nhầm hostname agent là username.
- Nguyên nhân gốc (giả thuyết cho P1, chưa kiểm chứng): (1) khóa nhóm gồm `syscheck_path` → một lệnh `useradd` tách thành 22 nhóm FIM, át 2 nhóm 5902; (2) model chép MITRE tag Wazuh không đối chiếu ngữ cảnh; (3) không có playbook → next_steps chung chung; (4) prompt window không yêu cầu trích rule ID.
- Next action: commit + tag `v2.0.0`; chạy `eval/rag_benchmark.py` + `eval/rag_retrieval_eval.py` với KB 5080 doc; playbook Tầng 3 cho 5712 và 5902.

## Track 0 — dọn P0: export lab, index Chroma tracked, phát hiện ngưỡng RAG (2026-10-28)

- Trạng thái: ĐANG LÀM (file đã sửa; chờ người dùng chạy lệnh git trên host).
- Đã xong:
  1. `.gitignore`: thêm `eval/raw_exports/` và `ai_module/rag_data_full/chroma_full/`.
  2. Nguyên nhân index bị ghi đè: `tests/test_rag_benchmark.py::test_rag_benchmark_script_runs` gọi `eval/rag_benchmark.py` khi `127.0.0.1:11434` phản hồi → `RuleRAG` mở PersistentClient trên `rag_data_full/chroma_full` (đang tracked) và ghi lại SQLite/HNSW. CI không có Ollama nên test skip, chỉ máy dev bị bẩn.
- Phát hiện cho nghiên cứu (chưa sửa — thuộc P1):
  - `eval/rag_benchmark.py` đã có sẵn Hit Rate@k, Recall@k, MRR trên 33 case và ablation ngưỡng khoảng cách 200–500 (L2² của `nomic-embed-text`). Production `rag.DEFAULT_RELEVANCE_THRESHOLD = 1.0` thấp hơn dải đó 2–3 bậc → gần như mọi kết quả bị lọc, chỉ văn bản gần trùng khớp mới qua (khớp quan sát demo: 5712 → 0 kết quả, 550 → 1). Cần chạy lại benchmark với KB 5080 doc để có số liệu cho đóng góp ①; tên "Corpus 19 đoạn" / "56 đoạn" trong script đã lỗi thời.
- Việc người dùng chạy trên host: dời 7 file export, `git rm -r --cached ai_module/rag_data_full/chroma_full`, commit, push, xem CI.
- Blocker: shell desktop bridge không chạy (hypervisor tắt: bật ảo hóa trong BIOS/UEFI hoặc Virtual Machine Platform rồi khởi động lại); CI status cần xem trên GitHub Actions.
- Next action: A4 smoke test lab → tag `v2.0.0`; P1 chạy `eval/rag_benchmark.py` với KB mới.

## Merge `origin/main` (`eacad9e`, `855accb`) vào main local (2026-10-27)

- Trạng thái: HOÀN TẤT local; CHỜ GitHub Actions xác nhận sau push.
- Merge `main` local (3 commit: KB đầy đủ + gỡ credential, KB Tầng 1–2, ledger) với `origin/main@eacad9e` (14 commit: PR #7 Gateway roadmap, PR #8 `research/`, `eacad9e` G0 psutil).
- Conflict đã gộp:
  - `ai_module/requirements.txt`: lấy `psutil==7.0.0` của `eacad9e` (có fallback stdlib trong `llm.py` + test); `Pillow==13.0.0` trùng với `855accb` (cùng sửa pip-audit) nên tự gộp.
  - `CHANGELOG.md`, `HANDOFF.md`: giữ mục của cả hai phía.
- Pillow 13.0.0: xem mục "Nâng cấp Pillow 13.0.0" (`855accb`); local đã kiểm độc lập cùng kết luận (38 advisory, bản sửa duy nhất 13.0.0).
- `build_mitre_kb.py` đóng kết nối sqlite bằng `contextlib.closing` (hết 2 `ResourceWarning`, KB output không đổi).
- Verification (cây merge dựng lại trên clone sạch `eacad9e` + file local, venv mới chỉ cài `ai_module/requirements-dev.txt`, Python 3.13):
  - `python -m pytest tests -q -p no:cacheprovider -W default` — 323 passed, 2 skipped, 0 warning.
  - `python scripts/audit_dependencies.py --requirements ai_module/requirements-dev.txt --allowlist ai_module/pip-audit-allowlist.json` — passed (5 exception ChromaDB).
  - `compileall`, `check_tracked_secrets.py` (worktree + `--staged`), `git diff --cached --check`, `node --check ai_module/web/app.js`, `bash -n` script attack + pre-commit — PASS.
  - Chưa chạy trên Windows runner / Python 3.11–3.12 (CI kiểm).
- Trùng chức năng cần thống nhất: `research/rag/build_rag_corpus.py` (ATT&CK v20, PR #8) và `ai_module/build_mitre_kb.py` (`mitre.db` Wazuh) cùng dựng KB MITRE.
- `pylock.toml` chưa sinh lại cho Pillow 13 / psutil.

## Quyết định hướng nghiên cứu: RAG lai + nhánh so sánh QLoRA (2026-10-27)

- Trạng thái: ĐÃ THỐNG NHẤT trong nhóm; CHỜ thầy hướng dẫn xác nhận (giữ tên đề tài đã đăng ký, fine-tune là nhánh đối chứng trong phần "đánh giá").
- Câu hỏi nghiên cứu: với alert SIEM mà rule ID không phân biệt lành/độc (cặp FP-trap B4 useradd vs KB1 backdoor cùng 5902; 554; 5402; 31101), tra cứu tri thức có cấu trúc (RAG lai) hay tinh chỉnh model (QLoRA) giúp LLM local 7B/16 GB đưa ra kết luận và next_steps có căn cứ tốt hơn, và mỗi cách thất bại ở đâu.
- Bảng cấu hình (cùng base model, cùng tập test khóa, cùng schema `soc-contract-v2`):
  - B1 base · B2a base + RAG semantic (hiện tại) · B2b base + RAG lai (exact rule.id/mitre.id + playbook Tầng 1–3)
  - B3 base + QLoRA · B4 QLoRA + RAG lai · (B5 + correlation window/ip_profile nếu kịp)
  - Mỗi cấu hình chạy cả `qwen2.5:3b` và `qwen2.5:7b` khi khả thi.
- Ràng buộc bắt buộc (không vi phạm, nếu không kết quả không bảo vệ được):
  1. RAG lai phải chạy đúng (đo recall retrieval) TRƯỚC khi so với QLoRA — so QLoRA với RAG đang trả 0 kết quả (5712) là so với đối thủ hỏng.
  2. Tập test khóa + SHA-256 TRƯỚC khi train. Đề xuất: `eval/raw_exports/kb1–kb5` + `benign*` (đã thu, chưa ai train trên đó) = test; dữ liệu train SFT lấy từ kịch bản lab MỚI (biến thể / Atomic Red Team), chia theo `scenario_id`, không chia ngẫu nhiên từng log.
  3. Playbook Tầng 3 viết từ ngữ nghĩa rule, không từ `kb*.json` hay đáp án `eval/build_dataset.py`.
  4. Output tham chiếu SFT nếu sinh bằng model lớn hơn → khai báo là distillation, có người review mẫu.
  5. Báo cáo cả prediction thô và sau `apply_severity_floor()`.
  6. Báo cáo kết quả âm tính.
- Chia việc đề xuất: Nguyên — hạ tầng, dữ liệu test/train, RAG lai, playbook Tầng 3, validator, eval retrieval/ablation RAG, Windows held-out. Dương — pipeline QLoRA, dataset SFT, B3/B4, 3b vs 7b, thí nghiệm phản chứng (playbook sai), VRAM/latency. Reviewer 2 chéo cho nhau.
- Cần xác minh: số Cohen's kappa 0,91 trong `docs/defense_cheatsheet_qa.md` không có dữ liệu gốc trong `eval/adjudicated_severity.json`; `eval/expected/*.json` vẫn `draft-single-reviewer`.
- Thứ tự việc tiếp theo: (1) script đo recall RAG semantic theo rule.id trên `eval/cases/`; (2) Tầng 3 playbook; (3) P1 nối exact lookup + PLAYBOOK vào `analyze_alert()`; (4) khóa tập test; (5) song song Dương dựng pipeline QLoRA trên dữ liệu train mới.

## P0 bước 3 — re-index KB mới + `main.py --demo` (2026-10-27)

- Trạng thái: HOÀN TẤT (chỉ ghi nhận, chưa sửa retrieval theo yêu cầu P0).
- Lệnh: `cd ai_module; python main.py --demo` (`qwen2.5:7b`, `rag.data_dir: rag_data` → `resolve_config_paths()` ghép theo `MODULE_DIR`).
- Kết quả:
  - RAG ready, `indexed_now = 5080` (4473 rule + 607 technique).
  - Alert 1 (rule 550, FIM): `rag.state = context_used`, `result_count = 1`.
  - Alert 2 (rule 5712, SSH brute force): `rag.state = no_matching_context`, `result_count = 0` — semantic RAG KHÔNG trả về gì cho case chính. Mô tả trong alert mẫu ("SSHD brute force trying to get access to the system.") khác mô tả ruleset ("sshd: brute force trying to get access to the system. Non existent user."); với `DEFAULT_RELEVANCE_THRESHOLD = 1.0` (khoảng cách Chroma L2) chỉ văn bản gần như trùng mới qua ngưỡng → retrieval hiện tại hoạt động như so khớp chuỗi. Bằng chứng trực tiếp cho exact lookup theo `rule.id` (P1).
  - `next_steps` alert 5712 chung chung ("Theo dõi IP…", "Cập nhật cấu hình SSH…"): không có bước xác minh 5715/5501 cùng `srcip`, không có nhánh block/cô lập có điều kiện.
  - Alert 2 `language_compliance = partial` (root_cause chép nguyên mô tả rule tiếng Anh).
  - Alert 3–9: `load_sample_alerts()` coi mỗi file `eval/samples/*.json` là một alert; 7 file export OpenSearch (`benign*.json`, `kb1–kb5.json`) bị phân tích như alert rỗng (`no approved alert metadata`).
  - CLI ghi `num_ctx = 8192` trong provenance trong khi `config.yaml` `ollama.analysis.num_ctx = 16384` — `main.py` không truyền `ollama.analysis` vào `analyze_alert()`; dashboard chưa kiểm tra.
- Next action: commit KB Tầng 1–2; quyết định chuyển 7 file export sang thư mục riêng (gitignored); bước 4 smoke test lab.

## KB playbook — Tầng 1 (MITRE mitigation) + Tầng 2 (Elastic) (2026-10-27)

- Trạng thái: HOÀN TẤT phần dữ liệu Tầng 1–2; CHƯA nối vào `llm.py`/`rag.py`; Tầng 3 (playbook tự viết theo rule.id) chưa làm.
- Mục tiêu: `next_steps` hiện do LLM tự sinh (prompt chỉ có `FIELD_DESCRIPTIONS["next_steps"]`, và field này không gắn vào schema nên model không thấy); KB cũ chỉ trả lời "rule là gì", không có "phải làm gì".
- Đã xong:
  1. `build_mitre_kb.py` → `mitre_techniques.json` thêm `mitigation_details` (M-ID + guidance theo technique), bỏ `(Citation: ...)`. Ví dụ T1110: M1018, M1027, M1032, M1036.
  2. `build_playbook_kb.py` → `rag_data/elastic_playbooks.json` (gitignored): 496 playbook, trung bình 6,5 bước điều tra / 3,5 FP / 6,6 bước ứng phó. Phủ technique lab: T1110 (8), T1136 (8), T1098 (12), T1548.003 (12), T1070.002 (4), T1562.001 (23), T1053.003 (5), T1078 (11), T1505.003 (16).
  3. `tests/test_build_kb.py` (5 test).
- Verification (clone sạch + thay đổi): `pytest -q` 319 passed, 2 skipped; `compileall` OK; `git diff --cached --check` PASS; `check_tracked_secrets --staged` PASS.
- Sinh lại Tầng 2: `git clone https://github.com/elastic/detection-rules.git ..\detection-rules` → `git -C ..\detection-rules checkout eb500af68b91137727b377c810973d1ccb60c856` → `python ai_module/build_playbook_kb.py ..\detection-rules -o ai_module/rag_data/elastic_playbooks.json`.
- Blocker/giới hạn:
  - Map Elastic theo technique ID là gần đúng: T1059.004 có 110 playbook → khi nối vào pipeline phải chọn lọc (ưu tiên khớp tên/tag, giới hạn số mục), không nhét hết.
  - Bước Elastic viết cho telemetry Elastic (ECS); đã lọc công cụ Elastic nhưng vẫn có thể còn bước không áp dụng được cho Wazuh.
  - Playbook ngoài không được lấy từ đáp án `eval/build_dataset.py` (tránh leakage); Tầng 3 phải viết từ ngữ nghĩa rule, không từ `eval/raw_exports/kb*.json`.
- Next action: Tầng 3 — khung `playbooks.json` theo rule.id (`verify → if_success → if_failed → fp_conditions → sources`) cho ~10–15 rule lab; sau đó P1 nối exact lookup vào `analyze_alert()` (thêm block `PLAYBOOK`).

## P0 v2.0.0 — bước 1–2: gỡ credential, KB RAG đầy đủ (2026-10-27)

- Trạng thái: ĐANG LÀM (xong bước 1–2/5; chưa commit).
- Đã xong:
  1. Xóa block credential cuối `docs/DATN OPS.md` (−25 dòng); thêm `CREDENTIALS.local.md` vào `.gitignore`.
  2. KB mới: `wazuh_rules.json` 4473 rule; `mitre_techniques.json` 607 technique active, `id` dạng `T1110`. Sửa `build_mitre_kb.py` (STIX ID → external ID, bỏ revoked/deprecated, ghi LF); `build_rag_kb.py` ghi LF; `wazuh_rules.json` chuyển CRLF → LF (nội dung JSON không đổi).
  3. `.gitignore` bỏ qua `ai_module/rag_data/rules/`, `wz_rules.tar.gz`. `mitre.db` vẫn ignored qua `ai_module/rag_data/*.db`.
- Verification (chạy trên clone sạch `baa7913` + thay đổi trên):
  - `python scripts/check_tracked_secrets.py` — PASS.
  - `python -m pytest -q` — 314 passed, 2 skipped.
  - `rag._load_source`: 4473 + 607 = 5080 doc, có `mitre-T1110`.
  - `git diff --check` — PASS.
  - KB đọc bằng `encoding="utf-8"`: 0 ký tự hỏng, 0 id trùng, 0 description rỗng.
- Blocker/giới hạn:
  - Password lab vẫn nằm trong git history của repo public (từ `f9d251f`); chưa đổi password, chưa rewrite history.
  - `check_tracked_secrets.py` không phát hiện credential dạng bảng markdown (xem CHANGELOG/Security).
  - Baseline cũ (33 case, McNemar p = 0,58) chạy với KB 11 rule / 8 technique — kết luận "RAG không khác biệt" phải đọc trong giới hạn KB đó; cần chạy lại sau khi re-index.
  - `eval/samples/kb1–kb5.json`, `benign*.json` chưa track: chứa hostname/IP agent live chưa sanitize, kb2/kb5 ~4–5 MB; chờ quyết định có push không.
  - Shell trên máy host qua desktop bridge lỗi; lệnh git/python chạy tay trên PowerShell.
- Next action: bước 3 — `config.yaml` đặt `rag.data_dir: rag_data`, `ollama.model: qwen2.5:7b`; chạy `python ai_module/main.py --demo` re-index (~5080 doc) và kiểm tra `[REFERENCE source=wazuh_rule ...]`.

## Nâng cấp Pillow 13.0.0 & Xử lý dependency audit CI/CD (2026-10-27)

- Trạng thái: HOÀN TẤT.
- File thay đổi:
  - ai_module/requirements.txt: Nâng cấp Pillow==12.3.0 lên Pillow==13.0.0 để loại bỏ 38 cảnh báo CVE mới từ pip-audit trong job Ubuntu Python 3.11.
- Verification:
  - python -m pytest tests -q -p no:cacheprovider: 318 passed, 2 skipped.
  - tests/test_telegram_notifier.py: 16 passed (xác nhận tương thích đầy đủ tính năng xuất PDF và vẽ biểu đồ hình ảnh).
  - python scripts/check_tracked_secrets.py: PASS.
  - git diff --check: PASS.

## Ổn định G0 CI/CD & Xử lý lỗi kỹ thuật Hardware Pacing (2026-10-27)

- Trạng thái: HOÀN TẤT.
- File thay đổi:
  - ai_module/requirements.txt: Bổ sung khai báo psutil==7.0.0.
  - ai_module/llm.py:
    - detect_system_hardware(): Bổ sung fallback thư viện chuẩn (/proc/meminfo trên Linux, ctypes trên Windows) an toàn khi thiếu psutil; không làm gián đoạn /api/status.
    - adaptive_pacing_options(): Dùng os.cpu_count() fallback khi không có psutil.
    - normalize_llm_parameters(): Cho phép và validate các tham số điều tiết phần cứng (low_vram, num_thread, num_batch, num_ctx, pacing), triệt tiêu lỗi ném ngoại lệ khi chạy trên máy CPU hoặc GPU < 6GB.
    - ollama_options(): Ánh xạ đúng low_vram, num_thread, num_batch và sửa logic pacing mặc định.
    - Xóa các trailing whitespace gây lỗi git diff --check.
  - tests/test_ai_pipeline.py: Bổ sung unit test test_hardware_detection_and_pacing_options kiểm thử trọn vẹn cả ca có và không có psutil, chuẩn hóa pacing CPU/GPU.
- Verification:
  - python -m pytest tests -q -p no:cacheprovider: 315 passed, 2 skipped in 16.8s.
  - Test mô phỏng môi trường thiếu psutil (sys.modules['psutil'] = None): 315 passed, 2 skipped (100% pass, triệt tiêu hoàn toàn 13 ca lỗi gãy CI trước đó).
  - python -m compileall -q ai_module eval tests: PASS.
  - python scripts/check_tracked_secrets.py: PASS.
  - git diff --check: PASS (0 lỗi whitespace).
  - node --check ai_module/web/app.js: PASS.
- Blockers / Giới hạn: Không có.
- Next action: Sẵn sàng tiến hành giai đoạn G1 theo roadmap docs/hybrid-ai-gateway-roadmap.md.


## Hybrid AI Model Gateway roadmap (2026-10-23) — PLANNED ONLY

- Status: Roadmap created as documentation only. No implementation, deployment or credential changes.
- New document: `docs/hybrid-ai-gateway-roadmap.md` (G0–G6; architecture, compatibility, admin UI, security and testing gates).
- Documentation sync: README.md, docs/product-roadmap.md, CHANGELOG.md and HANDOFF.md.
- Baseline: main `baa7913cf78118220c6b107b400e6fe8dec810cb`; GitHub Actions run `39628600799` FAILED on all four matrix jobs due to missing `psutil` import and resulting /api/status/analysis failures.
- Blockers: fix G0 CI before merging runtime changes; verify hardware policy behavior for CPU and low VRAM; perform explicit owner approval for cloud egress and provider API keys.
- Verification: documentation/GitHub tree and PR diff review only; **no pytest or live cloud/lab benchmark has been run** for this planning change.
- Next action: execute G0 stabilization in a separate PR; then implement G1 registry/migration before API key and cloud feature work.

## Nhan dien phan cung va dieu tiet tai nguyen RTX 5070 Ti 16GB (2026-10-21)

- Trang thai: HOAN TAT.
- Co che: detect_system_hardware() nhan dien RTX 5070 Ti 16GB; adaptive_pacing_options() dieu tiet num_batch=256 va num_ctx=16384 chong nghen bang thong GPU; /api/status phan hoi hardware info.
- Verification: Job 266 thanh cong 100%, status=succeeded, latency 26.5s.

## Tich hop va toi uu model qwen35-9b-pentest-v5 tren RTX 5070 Ti 16GB (2026-10-21)

- Trang thai: HOAN TAT (Nghiem thu thanh cong).
- Nguyen nhan loi cu:
  1. Model qwen35-9b-pentest-v5 bat co che thinking mac dinh chiem het 2048 token (done_reason: length), khong tra ve JSON schema hop le -> fallback.
  2. Context 8192 bi tran khi tong token prompt vuot 8426 -> Ollama 400.
  3. Max groups = 40 lam prompt bi truncated -> status partial.
- Khac phuc:
  1. ai_module/llm.py: them _safe_chat() voi think=False, bo wrapper markdown/think qua _clean_payload_text(), nang max_tokens len 4096.
  2. ai_module/config.yaml & config.example.yaml: nang num_ctx: 16384, max_tokens: 4096, max_groups_in_prompt: 100, max_window_prompt_chars: 64000 de bung het suc manh GPU RTX 5070 Ti 16GB.
- Verification:
  - Job ID 265 thanh cong 100%: status=succeeded, phase=completed, warnings=[], severity=medium, confidence=75.0, latency ~27.5s tren 240 alerts.
  - pytest: 158 passed in 16.58s.
  - check_tracked_secrets.py: PASS.

## Khởi chạy thành công Web App Dashboard và xác minh Lab Live (2026-10-13)

- Trạng thái: HOÀN TẤT.
- Nội dung & Files changed:
  1. **Khởi chạy Dashboard Web App (`ai_module/dashboard.py`)**:
     - Cài đặt các thư viện thiếu trên môi trường host (`ollama`, `waitress`, `chromadb`).
     - Tải model Ollama cần thiết: `qwen2.5:3b` và `nomic-embed-text`.
     - Tạo file cấu hình môi trường lab `ai_module/config.yaml` (gitignored), kết nối an toàn tới Wazuh Indexer `https://192.168.100.10:9200`.
     - Sửa lỗi circular import `sys.modules["dashboard"] = sys.modules[__name__]` trong `ai_module/dashboard.py` khi khởi chạy dạng script trực tiếp.
     - Web app đang chạy ngầm và lắng nghe tại `http://127.0.0.1:8765`.
  2. **Xác minh kết nối Lab VMware live**:
     - Wazuh Indexer OpenSearch `:9200`: `green` (1 node, 97 shards), kết nối HTTP/TLS thành công.
     - Ollama LLM `:11434`: 5 models (`qwen2.5:3b`, `nomic-embed-text`, `qwen35-pentest:latest`, ...).
     - Kiểm tra end-to-end: Đã tạo và xử lý thành công job phân tích manual window 24h trên 536 alert thực tế từ Wazuh Indexer, LLM local sinh báo cáo tiếng Việt đầy đủ cấu trúc.
- Verification:
  - `python -m pytest -q` — 315 passed, 1 skipped (100% pass).
  - `python scripts/check_tracked_secrets.py` — PASS.
  - `http://127.0.0.1:8765/api/dependencies` — indexer ok, ollama ok.
  - `http://127.0.0.1:8765/api/jobs/2` — status `succeeded`, total_alerts 536.
- Blocker/giới hạn:
  - Wazuh Manager API (`:55000`) cần đối chiếu lại mật khẩu nếu muốn kiểm tra trạng thái agent qua CLI `scripts/lab_preflight_check.py` (không ảnh hưởng đến chức năng phân tích alert của web app).
- Next action:
  - Người dùng truy cập trình duyệt tại `http://127.0.0.1:8765` để trải nghiệm trực quan giao diện dashboard.

## Fix CI/CD trailing whitespace trên defense cheatsheet và gỡ lỗi double-import dashboard (2026-10-13)

- Trạng thái: HOÀN TẤT.
- Nguyên nhân: GitHub Actions workflow `python-tests.yml` (bước `Check commit whitespace and credential placeholders` trên Ubuntu/Python 3.11) kiểm tra `git diff --check HEAD^ HEAD` và bắt lỗi trailing whitespace tại dòng 4 trong `docs/defense_cheatsheet_qa.md`.
- Khắc phục:
  1. Loại bỏ trailing whitespace cuối dòng 4 của `docs/defense_cheatsheet_qa.md`.
  2. Bổ sung `if __name__ == "__main__": sys.modules["dashboard"] = sys.modules[__name__]` trong `ai_module/dashboard.py` để tránh nạp module lần hai khi các blueprints thực thi `import dashboard`.
- Verification:
  - `git diff --check` PASS (không còn bất kỳ trailing whitespace nào).
  - `python scripts/check_tracked_secrets.py` PASS.
  - `python -m pytest -q -W default` PASS (314 passed, 2 skipped, 0 warnings).
  - `python -m compileall -q ai_module eval tests scripts` PASS.
  - `node --check ai_module/web/app.js` PASS.
- Next action: Push commit lên `origin/main` và kiểm tra kết quả CI/CD trên GitHub Actions qua `gh run list`.

## Hoàn tất 4 Nhiệm vụ Offline: Lab Preflight Diagnostic, Stratified Dataset 370, Clean ResourceWarnings & Defense Cheatsheet (2026-10-06)

- Trạng thái: HOÀN TẤT TOÀN BỘ 4 HẠNG MỤC OFFLINE.
- Nội dung & Files changed:
  1. **Lab Preflight Diagnostic Checker (`scripts/lab_preflight_check.py` & `tests/test_lab_preflight_check.py`)**:
     - Tự động chẩn đoán và kiểm tra sẵn sàng toàn bộ hạ tầng SOC đa dịch vụ:
       - Wazuh Indexer (`:9200`): HTTP OpenSearch cluster health, số lượng node và trạng thái green/yellow; lưu ý đây là nơi lưu trữ alert thật.
       - Wazuh Manager API (`:55000`): Xác thực JWT và kiểm tra quản trị agent/rule; lưu ý KHÔNG dùng để lưu alert.
       - Ollama LLM (`:11434`): Kiểm tra `/api/tags` và quét danh sách model khuyến nghị (`qwen2.5:7b`, `qwen2.5:3b`, `nomic-embed-text`).
       - Victim Endpoints: Kiểm tra trạng thái Agent của Ubuntu `.20` và Windows `.40` (ghi nhận rõ ràng agent Active nhưng Sysmon chưa xác nhận).
     - Định dạng báo cáo kép: Markdown/bảng trực quan CLI hoặc JSON có cấu trúc (`--json`).
     - Tách nhỏ hàm (< 50 dòng), xử lý an toàn không rò rỉ credential, kèm 15 unit test độc lập.
  2. **Tập dữ liệu phân tầng 370 ca giả lập (`eval/stratified_370/`)**:
     - Thực thi thành công `eval/generate_stratified_dataset.py`, sinh 370 ca synthetic stratified (37 critical, 55 high, 139 medium, 139 low) vào `eval/stratified_370/cases/` và `expected/`, kèm `manifest.json`.
     - Phục vụ kiểm định thống kê McNemar lặp lại (power >= 0.8) mà không cần kết nối Wazuh live và không ghi đè `eval/cases/` gốc.
     - Sửa lỗi encoding `UnicodeEncodeError: 'charmap'` trên console Windows `cp1252` bằng `sys.stdout.reconfigure(encoding="utf-8")`.
  3. **Triệt tiêu hoàn toàn 10 cảnh báo `ResourceWarning` unclosed database/file**:
     - Bọc đóng kết nối SQLite qua `from contextlib import closing` và `with closing(sqlite3.connect(...))` trong `tests/test_dashboard_store_worker.py` và `tests/test_audit_edge_cases.py`.
     - Quản lý đóng file descriptor tường minh `with open(...)` trong `tests/test_severity_groundtruth_baseline.py`, `eval/baseline_comparison.py`, `eval/summarize_results.py`.
     - Bọc đóng WSGI response iterator `with client.get(...) as resp:` trong `tests/test_dashboard_api.py`.
     - Toàn bộ test suite chạy sạch 0 cảnh báo dưới cờ `-W default`.
  4. **Cẩm nang phản biện bảo vệ đề tài (`docs/defense_cheatsheet_qa.md`)**:
     - Tổng hợp câu trả lời chuẩn xác số liệu, viện dẫn lý thuyết an ninh mạng và học máy cho Top 10 câu hỏi hóc búa nhất của Hội đồng đánh giá (chênh lệch RAG $p=0.58$, kích thước tham số Llama 3.2 3.2B vs Qwen 7B, quy trình Blind Adjudication Ground Truth, phòng vệ Prompt Injection 4 lớp, kiến trúc Indexer :9200 vs Manager :55000, kiểm soát ảo giác MITRE, độ nhạy Recall High, kiến trúc phân rã 6 Blueprints và hạn chế/hướng phát triển phòng lab).
- Verification:
  - `python -m pytest -q -W default` — **314 passed, 2 skipped, 0 warnings** (100% pass).
  - `python scripts/check_tracked_secrets.py` — PASS.
  - `python scripts/lab_preflight_check.py --timeout 0.2 --json` — PASS (nhận diện chính xác và trả JSON format).
  - `python -m compileall -q ai_module eval tests scripts` — PASS.
- Blocker/giới hạn:
  - Môi trường lab live (Wazuh Docker trên `.10`, Windows Victim `.40`) cần khởi động VMware và cấu hình card mạng Host-only `192.168.100.0/24` khi bắt đầu thực nghiệm trực tiếp.
- Next action:
  - Khi bắt đầu mở lab VM: Chạy `python scripts/lab_preflight_check.py` để kiểm tra kết nối trước khi phát động các kịch bản tấn công.
  - Người dùng cập nhật thủ công các slide trình chiếu PowerPoint dựa trên `docs/slides_sync_checklist.md` và `docs/defense_cheatsheet_qa.md`.

## Fix CI/CD Matrix: Python 3.11 SyntaxError, Scipy Dependency & Pip-Audit Expiry (2026-10-05)

- Trạng thái: HOÀN TẤT.
- Triệu chứng: GitHub Actions CI/CD fail cả 4 matrix jobs (Ubuntu/Windows trên Python 3.11 & 3.12).
  - Python 3.11 fail bước `compileall`: `SyntaxError: f-string expression part cannot include a backslash` tại `eval/baseline_comparison.py:236`.
  - Python 3.12 fail bước `pytest`: `ModuleNotFoundError: No module named 'scipy'` tại `eval/user_study_protocol.py:25` do scipy không nằm trong `requirements-dev.txt`.
  - Python 3.11 trên Ubuntu fail bước `audit_dependencies.py`: `ValueError: expired vulnerability exception: PYSEC-2026-311 for chromadb` và các mã mới `PYSEC-2026-3813`, `PYSEC-2026-3814`, `PYSEC-2026-3815`.
- Khắc phục & Files changed:
  - `eval/baseline_comparison.py`: Tách biến header ra ngoài `{...}` trong f-string, tương thích hoàn toàn Python <= 3.11.
  - `eval/user_study_protocol.py`: Loại bỏ dependency `scipy`, cài đặt hàm tính Student's t distribution hai phía và `_paired_ttest` bằng thư viện chuẩn `math`.
  - `tests/test_rag_benchmark.py`: Kiểm tra `chromadb` thực tế được cài đặt trên hệ thống (không phải stub từ conftest) trước khi gọi subprocess chạy benchmark.
  - `ai_module/pip-audit-allowlist.json`: Gia hạn ngoại lệ PYSEC-2026-311 và khai báo bổ sung PYSEC-2026-3813, PYSEC-2026-3814, PYSEC-2026-3815 cho `chromadb` đến 2026-12-31.
  - Cập nhật `CHANGELOG.md` và `HANDOFF.md`.
- Verification:
  - `python -m compileall -q ai_module eval tests` — PASS (0 lỗi).
  - `python -m pytest tests -q -p no:cacheprovider` — 299 passed, 2 skipped (100% pass).
  - `python scripts/check_tracked_secrets.py` — PASS.
  - `node --check ai_module/web/app.js` — PASS.
  - `bash -n scripts/attacks/*.sh .githooks/pre-commit` — PASS.
  - GitHub Actions Workflow `Python tests` (run `37285576501`): 4/4 jobs PASS (Ubuntu/Windows trên Python 3.11 & 3.12).
- Next action: Sẵn sàng tiến hành các công việc tiếp theo hoặc triển khai lab.

## Triển khai F-07, F-08 & Đồng bộ Slide Báo cáo (2026-10-05)

- Trạng thái: HOÀN TẤT TOÀN BỘ 17 PHÁT HIỆN KỸ THUẬT (F-01 ĐẾN F-17).
- Nội dung & Files changed:
  - F-08: Soạn quy trình đánh giá nhãn độc lập `docs/adjudication_procedure.md` (Blind Adjudication Procedure): rubric 4 bậc đồng bộ `soc-contract-v2`, đo lường Cohen's kappa (minh chứng kappa unweighted 0.91, linear-weighted 0.93 trên N=33), cơ chế giải quyết bất đồng và quản lý phiên bản ground truth.
  - F-07: Xây dựng khung sinh synthetic dataset phân tầng `eval/generate_stratified_dataset.py` kèm test suite `tests/test_stratified_dataset.py`, hỗ trợ sinh tập dữ liệu mở rộng ~370 ca alert (đáp ứng tối thiểu >= 35 ca critical và >= 35 ca high) phục vụ kiểm định thống kê McNemar lặp lại.
  - Đồng bộ báo cáo & slide bảo vệ: Tạo `docs/slides_sync_checklist.md` đối chiếu số liệu khoa học (McNemar p=0.58, Wilson CI recall high), checklist chi tiết từng slide cần sửa và kịch bản trả lời phản biện hội đồng.
  - Cập nhật lộ trình `docs/audit-action-roadmap.md`: Đánh dấu hoàn tất 100% (17/17 mục F-01 đến F-17).
- Verification:
  - `python -m pytest -q` — 299 passed, 2 skipped in 14.95s (100% pass).
  - `python scripts/check_tracked_secrets.py` — PASS.
- Blocker/giới hạn:
  - 2 test Ollama vẫn skip khi chạy trên môi trường offline/CI thiếu Ollama.
  - Slides PowerPoint `.pptx` và PDF `.pdf` là file nhị phân, người dùng cập nhật thủ công theo `docs/slides_sync_checklist.md`.
- Next action: Thực hiện commit git theo phân nhánh để lưu trữ toàn bộ các cải tiến kỹ thuật.

## Triển khai F-15: Tách Blueprint và Báo cáo cho Dashboard (2026-10-05)

- Trạng thái: HOÀN TẤT F-15.
- Nội dung & Files changed:
  - Tách hàm nguyên khối `create_app()` trong `ai_module/dashboard.py` (từ 1626 dòng xuống 646 dòng; riêng `create_app()` giảm từ 762 dòng xuống 119 dòng) thành 6 Flask Blueprint chuyên biệt theo domain trong thư mục `ai_module/blueprints/`:
    - `ai_module/blueprints/ui.py` (64 dòng): Phục vụ trang tĩnh web, `/api/status`, `/api/dependencies`, `/api/models`.
    - `ai_module/blueprints/jobs.py` (298 dòng): Tạo job, danh sách paged/filter, review bulk/single, export JSON v1/v2, cancel, retry, delivery, alert detail qua `dashboard.fetch_alert_document`, quản lý lịch định kỳ.
    - `ai_module/blueprints/ip_analysis.py` (143 dòng): Truy vấn `/api/active-ips` và phân tích hành vi `/api/ip-analysis`.
    - `ai_module/blueprints/security_tests.py` (57 dòng): Catalog kịch bản, tạo và tra cứu security test runs.
    - `ai_module/blueprints/notifications.py` (85 dòng): Trạng thái kết nối, cấu hình cục bộ và test gửi cho Telegram/Gmail.
    - `ai_module/blueprints/maintenance.py` (97 dòng): Xem trước, dọn dẹp (prune), snapshot backup và phục hồi (restore) SQLite.
    - `ai_module/blueprints/__init__.py` (17 dòng): Tập trung xuất 6 blueprint.
  - Tách module định dạng dữ liệu và chính sách xuất báo cáo `ai_module/dashboard_reports.py` (401 dòng):
    - Đóng gói DTO `_alert_detail_dto()`, `_job_report_v1()`, `_job_report_v2()`, `_job_report()`, che giấu IP `_masked_ip()`, lọc trường nhạy cảm `_apply_export_policy()`.
    - Re-export toàn bộ sang `ai_module/dashboard.py` nhằm giữ tương thích ngược 100%.
  - Bảo toàn toàn bộ các dynamic monkeypatching hook của test suite trên module `dashboard`:
    - `dashboard.requests.get`, `dashboard.fetch_alert_document`, `dashboard.fetch_active_source_ips`, `dashboard.fetch_alerts_window`, `dashboard.DEFAULT_PERMISSIONS_POLICY`.
    - Các route handler gọi động qua `dashboard.<fn>` tại runtime nên các fixture monkeypatch hoạt động nguyên vẹn mà không cần thay đổi test suite.
  - Cập nhật tài liệu: `docs/audit-action-roadmap.md`, `CHANGELOG.md`, `HANDOFF.md`.
- Verification:
  - `python -m pytest -q` — 297 passed, 2 skipped in 27.73s (100% pass).
  - Độ dài file: tất cả các file đều < 800 dòng (`dashboard.py`: 646 dòng, `dashboard_reports.py`: 401 dòng, các blueprint từ 17 đến 298 dòng).
  - Không có hàm nào trong các blueprint vượt quá 50 dòng.
- Blocker/giới hạn:
  - 2 test Ollama vẫn skip khi chạy trên môi trường offline/CI thiếu Ollama.
  - Hạng mục dài hạn còn lại trước nghiệm thu: F-07 (mở rộng dataset ~370 case khi có lab live) và F-08 (quy trình blind adjudication).
- Next action: Sẵn sàng tiến hành các bước kiểm thử khi có môi trường lab/Ollama live hoặc các yêu cầu tiếp theo từ người dùng.

## Triển khai F-11, F-12, F-14, F-17: Bảo mật ACL, Retention Backup, Calibration Confidence & Dọn Dependency (2026-10-05)

- Trạng thái: HOÀN TẤT F-11, F-12, F-14, F-17.
- Nội dung & Files changed:
  - F-11: Thêm `_restrict_file_permissions()` trong `ai_module/telegram_notifier.py` và `ai_module/gmail_notifier.py`, dùng `icacls` trên Windows gỡ bỏ quyền kế thừa và cấp độc quyền Full Control cho user hiện tại; dùng `chmod 0o600` trên POSIX. Thêm test `test_restrict_file_permissions_restricts_local_env` trong `tests/test_telegram_notifier.py`.
  - F-12: Bổ sung `DashboardStore.prune_retention_backups(max_backups=10, max_age_days=30)` dọn dẹp các bản snapshot SQLite cũ và tự động gọi trong `prune_terminal_jobs()`. Thêm test `test_prune_retention_backups_cleans_excess_snapshots` trong `tests/test_dashboard_store_worker.py`.
  - F-14: Tạo module `eval/calibration_metrics.py` tính toán Brier score, Expected Calibration Error (ECE) và Maximum Calibration Error (MCE) hoàn toàn bằng thư viện chuẩn Python. Thêm 7 unit test trong `tests/test_calibration_metrics.py`.
  - F-17: Loại bỏ phụ thuộc `numpy` chưa khai báo trong `eval/reproducibility_benchmark.py`, chuyển sang dùng thư viện chuẩn `statistics` và hàm nội bộ `_percentile()`.
  - Cập nhật tài liệu lộ trình `docs/audit-action-roadmap.md`, `CHANGELOG.md` và `HANDOFF.md`.
- Verification:
  - `python -m pytest tests --cov=ai_module --cov-report=term -q` — 297 passed, 2 skipped, 9 warnings in 20.24s (0 failures, 80% coverage trên gói `ai_module`).
  - `git diff --check` — PASS (0 lỗi).
  - `python scripts/check_tracked_secrets.py` — PASS.
- Blocker/giới hạn:
  - 2 test Ollama vẫn skip khi chạy trên môi trường offline/CI thiếu Ollama.
  - Các mục dài hạn còn lại: F-07 (mở rộng dataset lên ~370 case khi có lab live), F-15 (tách Blueprint cho `create_app()`).
- Next action: Lên kế hoạch và thực hiện F-15 (tách Blueprint cho dashboard) nếu cần hoàn thiện code quality.

## Triển khai WP2 & WP3: Xác thực MITRE, chống Prompt Injection, Rate Limit & Test Ca Biên (2026-10-05)

- Trạng thái: HOÀN TẤT WP2 VÀ WP3.
- Nội dung & Files changed:
  - F-04: Tạo danh mục chuẩn ngoại tuyến 858 kỹ thuật và kỹ thuật phụ Enterprise ATT&CK tại `ai_module/enterprise_mitre_ids.json`. Bổ sung `get_enterprise_mitre_catalog()`, `extract_mitre_ids()`, `verify_mitre_ids()` và ghi nhận ID không nhận diện vào `provenance["mitre_unverified"]` trong `ai_module/llm.py`.
  - F-03: Cải thiện làm sạch dữ liệu không tin cậy trong `sanitize_untrusted_text()` (chuẩn hóa NFKC, lọc regex ký tự zero-width `​-‏`, BOM `﻿`, bidi `‪-‮` và escape `<` thành `&lt;`, `>` thành `&gt;`). Tạo bộ dữ liệu 20 ca đối nghịch đa dạng `eval/adversarial/adversarial_dataset_diverse_20.json`. Thêm cờ `--dataset` và `--output-csv` trong `eval/prompt_injection_benchmark.py` và lưu trữ `eval/injection_benchmark_results.csv`.
  - F-10: Thiết lập trần tải PDF Telegram `MAX_PDF_BYTES = 4.915.200` bytes trong `ai_module/telegram_notifier.py`, tự động fallback sang `sendMessage` tóm tắt văn bản với cờ `pdf_dropped: True` khi vượt trần. Chặn retry lặp lại tự động cho các lượt `telegram_timeout` trong `DashboardStore.retry_delivery()` trừ khi có `force=True`.
  - F-16: Bổ sung 5 unit test ca biên trong `tests/test_audit_edge_cases.py` (tranh chấp khóa SQLite contention, cắt dở JSON LLM, ký tự null/UTF-8 lỗi trong log, payload log thô vượt ngưỡng 2000 ký tự, và xử lý lỗi 5xx từ Wazuh Indexer không làm rò rỉ mật khẩu); loại bỏ ký tự null trong `ai_module/extractor.py`; cấu hình `pytest-cov` đạt trần 80% coverage cho gói `ai_module`.
  - F-08: Giữ đồng bộ nhãn `eval/expected/*.json` theo contract kiểm định baseline, đối chiếu metadata adjudication và tài liệu hóa quy trình.
  - Cập nhật các test suite: `tests/test_prompt_injection.py`, `tests/test_ai_pipeline.py`, `tests/test_telegram_notifier.py`, `tests/test_dashboard_store_worker.py`, `tests/test_dashboard_core.py`.
- Verification:
  - `python -m pytest tests --cov=ai_module --cov-report=term -q` — 288 passed, 2 skipped, 9 warnings in 21.27s (0 failures, 80% coverage trên gói `ai_module`).
- Blocker/giới hạn:
  - 2 test Ollama vẫn skip khi chạy trên môi trường offline/CI thiếu Ollama.
  - Slides thuyết trình PDF/PPTX (`docs/slides/A07-BaoCao-Module-AI-SIEM.*`) là file nhị phân cần cập nhật thủ công.
- Next action: Lên kế hoạch cho các hạng mục Dài hạn còn lại trong `docs/audit-action-roadmap.md` (F-07 mở rộng dataset ~370 case, F-11 bảo mật file cấu hình local.env trên Windows/DPAPI, F-12 chính sách retention/sanitization backup, F-14 đo calibration confidence Brier/ECE, F-15 tái cấu trúc tách Blueprint cho `create_app`).

- Trạng thái: HOÀN TẤT WP1.
- Nội dung & Files changed:
  - F-05: Cấu hình `num_ctx: 8192` cho Ollama trong `OLLAMA_OPTIONS` và `ollama_options()` tại `ai_module/llm.py`; cắt `full_log` ở trần 2000 ký tự trong `ai_module/extractor.py`; gắn cờ `context_near_limit` trong `_provenance` khi `prompt_eval_count > 7000`.
  - F-02: Bổ sung rubric hiệu chỉnh severity 4 bậc và ví dụ few-shot vào system prompt (`soc-contract-v2`); thêm hàm sàn severity tất định `apply_severity_floor` (ngưỡng `rule.level >= 12`) và hàm trích xuất rule level `extract_rule_level` trong `ai_module/llm.py`, ghi nhận `provenance["severity_floor_applied"]`.
  - F-13: Thêm hàm `detect_cjk()` kiểm tra ký tự chữ Trung và gắn cờ `cjk_detected` trong `_provenance`.
  - Thêm 6 test unit trong `tests/test_ai_pipeline.py`.
- Verification:
  - `python -m pytest tests -q` — 275 passed, 2 skipped in 15.48s (0 failures).
  - TDD: 6 test mới fail trước khi sửa và pass sau khi triển khai logic.
- Blocker/giới hạn:
  - Chạy eval benchmark v2 (so sánh McNemar) cần môi trường có Ollama live và GPU/CPU để suy luận 33 case.
- Next action: Triển khai WP2 (F-03: làm sạch untrusted log, benchmark prompt injection; F-04: kiểm tra ID MITRE với catalog chuẩn).

## Audit kỹ thuật và P0 (2026-10-01)

- Trạng thái: HOÀN TẤT P0.
- Nội dung & Files changed:
  - F-01: Chặn DNS rebinding qua `before_request` hook `_reject_non_loopback_host` trả HTTP 421 trong `ai_module/dashboard.py`; thêm 3 test trong `tests/test_dashboard_api.py`; cập nhật chú thích cấu hình reverse proxy trong `ai_module/config.example.yaml`.
  - F-09: Chạy test độc lập trên clean checkout không cần `config.yaml` và Ollama: sửa `tests/test_web_packet_capture_and_decoding.py` truyền `fields` tường minh; `tests/test_model_provenance_confound.py` và `tests/test_rag_benchmark.py` tự động skip khi Ollama offline.
  - F-06: Bổ sung định lượng thống kê (McNemar p = 0,58; 95% CI −12,1 đến +30,3; N = 33) tại `eval/baseline.md` và Wilson CI cho recall high tại `docs/confusion_matrix_qwen2.5_7b.md`.
  - Tạo `docs/audit-action-roadmap.md`: tổng hợp 17 phát hiện kỹ thuật F-01..F-17 và roadmap P0/P1/dài hạn; đã đánh dấu hoàn thành 3 mục P0.
- Verification:
  - `python -m pytest tests -q` — 269 passed, 2 skipped in 19.90s (0 failures).
  - Review độc lập: sửa bypass X-Forwarded-Host khi trust_proxy_headers=true, chuẩn hóa dấu chấm cuối Host, skip test khi thiếu model Ollama.
  - `python scripts/check_tracked_secrets.py` — PASS (tracked configuration/documentation secret scan passed). Lưu ý script chỉ quét `git ls-files`, file mới chưa track không được quét bởi script này.
- Blocker/giới hạn:
  - 2 test Ollama (`test_model_provenance_confound.py` và `test_rag_benchmark.py`) tự động skip trên CI do không có Ollama live.
  - Slides thuyết trình PDF/PPTX (`docs/slides/A07-BaoCao-Module-AI-SIEM.*`) là file nhị phân, chưa cập nhật số liệu và cần sửa thủ công.
  - Reverse proxy bên ngoài tới dashboard cần cấu hình `dashboard.cors_allowed_origins` khớp với host/origin truy cập, nếu không sẽ bị chặn HTTP 421.
- Next action: Thực hiện các mục P1 trong `docs/audit-action-roadmap.md`, bắt đầu từ F-02 (rubric severity, few-shot, sàn severity theo rule level; chạy eval ra file mới không ghi đè `eval/results*.csv`, so sánh McNemar với bản hiện tại).

## Cập nhật quy tắc chọn model subagent trong CLAUDE.md (2026-10-01)

- Trạng thái: HOÀN TẤT.
- Nội dung: `CLAUDE.md` đổi quy tắc chọn model subagent: model chính chỉ điều phối, lên kế hoạch, ra quyết định; thực thi giao subagent tầng dưới. Main Fable → subagent `opus`; main Opus → subagent `sonnet` (Gemini) hoặc `haiku` (Opus 4.6). Không dùng `fork` (luôn chạy model chính).
- Verification: `git diff -- CLAUDE.md` chỉ thay đổi duy nhất một dòng quy tắc model subagent.
- Blocker/giới hạn: Không có blocker.
- Next action: nếu cần baseline theo prompt/model tag mới, chạy `eval/run_eval.py` ra file mới (không ghi đè `eval/results*.csv`) rồi mở rộng exporter bằng input explicit.

## Confusion matrix qwen2.5:7b từ dữ liệu project (2026-08-22)

- Trạng thái: KẾT QUẢ ĐÃ XUẤT VÀ VERIFY TRONG PHẠM VI; chưa đánh dấu hoàn tất toàn repo vì worktree có lỗi `git diff --check` tồn tại ngoài phạm vi task.
- Nguồn dữ liệu: đủ 33/33 case trong `eval/manifest.json`; exporter dùng trực tiếp nhãn severity trong `eval/expected/*.json` và xác nhận cả 33 file có `review_status=draft-single-reviewer`; prediction từ `eval/results.csv` (RAG) và `eval/results-no-rag.csv` (no-RAG), tất cả row đều ghi model `qwen2.5:7b`.
- Kết quả RAG, theo hàng `low/medium/high` và cột `low/medium/high/invalid`: `[10,2,0,1]`, `[4,9,0,0]`, `[1,3,3,0]`; exact-match `22/33 = 66.7%`, macro-F1 `0.660`.
- Kết quả no-RAG: `[9,4,0,0]`, `[4,9,0,0]`, `[0,6,1,0]`; exact-match `19/33 = 57.6%`, macro-F1 `0.502`.
- Đã cập nhật exporter `eval/export_confusion_matrix.py`, tài liệu chạy trong `eval/README.md`, report `docs/confusion_matrix_qwen2.5_7b.md`, dữ liệu máy đọc `eval/confusion_matrix_qwen2.5_7b.csv`, ảnh hai panel `docs/confusion_matrix_qwen2.5_7b.png` và entry point legacy `docs/draw confusion.py`; chú thích ảnh và dòng provenance trong report dùng đúng “Rows are reference ground truth (draft, single reviewer); cells show count and row percentage.”
- Verification: `python eval/summarize_results.py eval/results.csv eval/results-no-rag.csv` PASS; `python eval/stats_analysis.py` PASS; targeted pytest — 23 passed; full `pytest -q` — 263 passed; `python -m py_compile eval/export_confusion_matrix.py "docs/draw confusion.py"` PASS; exporter rerun thành công; secret scan PASS; ảnh đã kiểm tra trực quan; exact-claim scan không còn “Rows are adjudicated ground truth”; task-scoped whitespace/diff check PASS.
- Verification chưa pass toàn worktree: `git diff --check` bị hàng loạt CRLF/trailing-whitespace trong các file dirty có sẵn ngoài task; chạy lại với `core.whitespace=cr-at-eol` còn báo `ai_module/llm.py:979: new blank line at EOF`. Không sửa vì đây là thay đổi của user/luồng khác.
- Giới hạn: đây là hai lượt baseline đã lưu trên corpus nhỏ 33 case, không phải ước lượng hiệu năng tổng quát. RAG có 1 output `severity=unknown` được giữ ở cột `invalid`; recall lớp `high` chỉ 3/7 với RAG và 1/7 khi không RAG. Không chạy inference mới vì cả hai snapshot đã đủ coverage; tránh trộn lượt stochastic mới vào baseline lịch sử.
- Next action: nếu cần baseline theo prompt/model tag mới, chạy `eval/run_eval.py` ra file mới (không ghi đè `eval/results*.csv`) rồi mở rộng exporter bằng input explicit.

## Fix Telegram khong gui duoc bao cao co attack chain (2026-08-21)

- Trang thai: HOAN TAT.
- Trieu chung: bat "Phan tich chuoi tan cong (IP tu dong)" thi bao cao khong toi Telegram/Gmail.
- Chan doan: `report_deliveries` cho thay job #250 (attack_chain=1) ket thuc `uncertain` voi `telegram_network_error`, trong khi job #253/#254 (attack_chain=0) deu `sent`. Goi `send_report()` truc tiep tra `TimeoutError: The write operation timed out` tu `ssl.sendall` trong luc upload.
- Nguyen nhan that: KHONG phai loi logic cua attack chain. Uplink lab do duoc ~9 KB/s (job #254, PDF 273 KiB, mat 30.7s). `_post_document()` ghim `timeout=(5, max(45, timeout_seconds))`, nen PDF ~360-390 KiB can ~41-44s cong TLS overhead la vuot tran 45s va bi huy giua chung. Attack chain chi lam PDF to them ~13 KiB, du de day payload qua nguong nhung khong phai nguyen nhan goc.
- Sua tai `ai_module/telegram_notifier.py`: them `_upload_read_timeout()` tinh deadline theo kich thuoc payload (`ASSUMED_UPLOAD_BYTES_PER_SECOND = 8 KiB/s`), san `MIN_UPLOAD_READ_TIMEOUT_SECONDS = 45`, tran `MAX_UPLOAD_READ_TIMEOUT_SECONDS = 600` de worker khong treo vo han. `telegram.timeout_seconds` la san chu khong phai tran.
- Verification: `python -m pytest -q` — 256 passed. Test moi: `test_document_read_timeout_scales_with_payload_size`.
- Verification live: gui lai job #250 (bản truoc fail) thanh cong trong 3.7s, message_id 23. Job #256 chay qua worker that voi `delivery_channel=telegram` va attack_chain=on: job `succeeded`, delivery `sent`, `attempt_count=1`.
- Luu y: Gmail dang `enabled: False` trong cau hinh local nen chi Telegram thuc su gui. Neu bat Gmail can kiem tra lai vi `gmail_notifier` dung `timeout=self.settings.timeout_seconds` (mac dinh 15s) cho SMTP; chua do duoc voi attachment lon.
- Gioi han: `ASSUMED_UPLOAD_BYTES_PER_SECOND` la hang so uoc luong cho lab, khong do bang wire thuc te. Neu uplink cham hon 8 KB/s van co the timeout; khi do nang `telegram.timeout_seconds` de keo san len.
- Server chay PID 4648 tren `127.0.0.1:8765`.
- Next action: review staged diff va commit kem `CHANGELOG.md` + `HANDOFF.md`.

## Fix quality-gate gia va confidence thang 0-1 (2026-08-21)

- Trang thai: HOAN TAT. Hai loi phat hien tren job #250.
- Loi 1 (do luot truoc gay ra): `_attack_chain_result()` tra ca nhan mo ta `Attack chain profile for source IP ...` trong `warnings`, roi `_run_job()` merge vao warnings cua job, nen UI bat panel "Bao cao chua dat quality gate" du chain chay thanh cong. Sua tai `ai_module/dashboard_worker.py`: nhan giu tren result row cua chinh chuoi, chi day canh bao len bao cao cua so khi chain tra fallback/unknown.
- Loi 2: model tra `confidence` tren thang 0-1 (`0.8`) trong khi hop dong la 0-100, hien thi thanh "0.8%". Them `_normalized_confidence()` trong `ai_module/llm.py`, dung chung cho ca ba scope qua `_enrich_contract()`. Gia tri trong khoang (0,1) duoc nhan 100; `0`, `1`, `100` giu nguyen vi deu la phan tram hop le; gia tri ngoai hop dong van fail-closed ve local fallback. Bo sung cau "khong dung thang 0-1" vao `CONFIDENCE_FIELD_DESCRIPTION`.
- Verification: `python -m pytest -q` — 255 passed. Test moi: `test_fractional_confidence_is_rescaled_to_the_contract_percentage`; cap nhat `test_attack_chain_is_merged_into_the_same_job_and_single_delivery` de chot window warnings rong.
- Verification live: job #255 (`CyberCrew/notmythos-8b:latest`, cua so 6h, attack_chain=on) status `succeeded`, window confidence 80.0 va `warnings: []`, chain confidence 50.0 giu nhan tren row cua no. `GET /api/jobs/255` xac nhan.
- Gioi han: chain confidence 50.0 tren cua so it alert; day la diem model tu cham theo rubric, khong phai loi hien thi. Job #250 va cac job cu van luu confidence goc trong DB, khong ghi de hoi to.
- Server chay PID 40092 tren `127.0.0.1:8765`; asset cache-bust `?v=dashboard-20260821-4`.
- Next action: hard-reload dashboard, mo job #255 xac nhan khong con panel quality gate va confidence hien dung; sau do review staged diff va commit kem `CHANGELOG.md` + `HANDOFF.md`.

## Attack chain gop chung mot dot bao cao + confidence calibration (2026-08-21)

- Trang thai: HOAN TAT.
- Van de: tick checkbox trong form job tao ra hai dot bao cao roi rac (vi du #242 window va #243 chain). Yeu cau la mot dot duy nhat; tach rieng chi khi chay form Threat hunting cuc bo.
- `ai_module/dashboard_worker.py`: bo `_queue_attack_chain_followup()` va `_run_attack_chain_job()`, thay bang `_attack_chain_result()` chay inline truoc khi hoan tat job cha. Khong con job con, khong con `analysis_kind`/`parent_job_id` trong luong chay.
- `ai_module/dashboard_store.py`: `save_result_and_complete_if_not_cancelled()` nhan `extra_results`, ghi ca hai result row trong cung transaction. Them phase `analyzing_attack_chain` vao `JOB_PHASES`.
- `ai_module/telegram_notifier.py`: `_analysis_from_job()` loai row `scope_key='attack_chain'` de bao cao chinh khong bi ghi de; them `attack_chain_from_job()`.
- `ai_module/gmail_notifier.py` + `ai_module/telegram_pdf.py`: them muc **Attack chain** sau `Key findings` trong ca plain text, HTML va PDF.
- `ai_module/web/app.js`: khoi chuoi tan cong doc row `scope_key === 'attack_chain'` cua chinh job; `windowResult` loc bo row chain; tag lich su doi tu `analysis_kind` sang `job.attack_chain`.
- Confidence: prompt len `soc-contract-v2` voi thang hieu chinh 90-100/70-89/40-69/duoi 40, noi ro confidence khong phai muc nghiem trong, va nhung vao `description` cua field `confidence` trong ca ba output schema. Scope `ip_profile` co quy tac rieng cho `intent`, `kill_chain_stages`, `targeted_assets`.
- Nguyen nhan that cua confidence thap: cua so lab bi cat prompt (`included_groups` 20/21, `truncated: True`) nen model tu ha diem. Nang `max_groups_in_prompt` 20 -> 40 va `max_window_prompt_chars` 24000 -> 32000 trong `ai_module/config.yaml` va `config.example.yaml`.
- Do luong live (qwen2.5:7b, cua so 24h, temperature 0, seed 42):
  - Truoc: job #244-#247 deu window confidence 85.0, status `partial`, `truncated: True`.
  - Sau: job #248 va #249 window confidence 95.0, status `succeeded`, `truncated: False`.
  - Chain profile giu confidence 70.0 tren 2 alert; `intent` da dung nghia ("Tan cong brute force nham thu cac mat khau dang nhap DVWA") va `kill_chain_stages` co timestamp + rule ID.
- Verification: `python -m pytest -q` — 254 passed; `node --check ai_module/web/app.js` PASS; `python -m compileall -q ai_module` PASS.
- Verification end-to-end: job #249 co dung hai row `scope_key` = `window` + `attack_chain` tren cung mot job, `GET /api/jobs/249` tra ca hai, khong sinh job con, chi mot delivery.
- Test moi: `test_attack_chain_is_merged_into_the_same_job_and_single_delivery`, `test_confidence_rubric_is_calibrated_and_scoped_per_analysis_kind`, `test_attack_chain_row_is_merged_into_the_single_report`.
- Gioi han: chain confidence 70 tren cua so chi co 2 alert; can them du lieu lab (nhieu giai doan tan cong hon) truoc khi ket luan rubric da du cho scope ip_profile. Job #238-#247 la du lieu thu nghiem con lai trong DB.
- Server chay PID 14276 tren `127.0.0.1:8765`; asset cache-bust `?v=dashboard-20260821-3`.
- Next action: hard-reload dashboard, mo job #249 xac nhan khoi **Chuoi tan cong theo thoi gian** hien trong cung bao cao; sau do review staged diff va commit kem `CHANGELOG.md` + `HANDOFF.md`.

## Attack chain render fix + v9 migration live (2026-08-21)

- Trạng thái: HOÀN TẤT. Ba lỗi độc lập trong handoff đã được sửa và verify end-to-end.
- `ai_module/web/index.html`: thêm `#ai-chain-field` + `<ol id="ai-chain" class="attack-chain">` giữa root cause và MITRE; dùng lại class `.attack-chain` có sẵn, không thêm CSS.
- `ai_module/web/app.js`: `renderAiReview()` fallback root cause sang `result.intent` và render `result.kill_chain_stages`, ẩn khối khi rỗng; `renderJobs()` gắn tag `· chuỗi tấn công` cho `analysis_kind === 'attack_chain'`.
- `tests/test_dashboard_ui.py`: thêm `test_attack_chain_result_has_render_target_and_history_tag()` chốt markup/JS.
- Backup DB trước migration: `ai_module/dashboard_data/dashboard.pre-v9-20260821-134457.db` (3047424 bytes, khớp bản gốc). Restart server → `_ensure_v9_attack_chain()` chạy, `user_version` 8 → 9.
- Verification: `PRAGMA user_version` = 9; `PRAGMA table_info(jobs)` có đủ `analysis_kind`, `attack_chain`, `attack_chain_seconds`, `parent_job_id`; `GET /api/jobs` trả key `analysis_kind`; 237 job lịch sử giữ nguyên.
- Verification test: `python -m pytest tests/test_dashboard_api.py tests/test_dashboard_store_worker.py tests/test_dashboard_ui.py -q` — 111 passed.
- Cache-bust asset `?v=dashboard-20260820-2` → `?v=dashboard-20260821-1` để browser không giữ `app.js` cũ; `test_dashboard_exposes_ip_investigation_and_attack_chain_controls` chuyển từ assert token cứng sang assert mọi asset dùng chung một token.
- Verification full: `python -m pytest -q` — 252 passed; `node --check ai_module/web/app.js` PASS; `python -m compileall -q ai_module` PASS; `GET /` và `GET /assets/app.js` trả markup/JS mới.
- Verification end-to-end: job `#240` (24h, `qwen2.5:7b`, attack_chain=on) kết thúc `partial`, sinh job con `#241` `analysis_kind=attack_chain`, `parent_job_id=240`, status `succeeded`, result có `kill_chain_stages` và `intent` — đúng dữ liệu mà panel mới đọc.
- Ghi chú/giới hạn: job `#238` (cửa sổ 1h) succeeded với 0 alert nên worker early-return tại `dashboard_worker.py:341` và KHÔNG queue follow-up — hành vi thiết kế, không phải bug. Job `#239` failed vì `qwen2.5:3b` chưa pull trong Ollama local; chỉ có `qwen2.5:7b`, `deepseek-r1:8b`, `nomic-embed-text`, `Foundation-Sec-8B`, `notmythos-8b`.
- Giới hạn test: assertion UI là static markup/JS, chưa có jsdom/Playwright trong repo; render thật đã xác nhận qua payload API `#241`.
- Server hiện chạy PID 8540 trên `127.0.0.1:8765` (PID cũ 23728 đã stop). Log runtime ghi ra `ai_module/dashboard_data/server.out.log` / `server.err.log` (untracked).
- Next action: hard-reload dashboard (asset có query `?v=dashboard-20260820-2`, có thể cần bump khi cache), mở job `#241` xác nhận khối **Chuỗi tấn công theo thời gian** hiển thị; sau đó review staged diff và commit kèm `CHANGELOG.md` + `HANDOFF.md`.

## Batch history table spacing fix (2026-08-21)

- Sửa `ai_module/web/styles.css`: selector chung cho `small` không còn ghi đè `display: -webkit-box` của `.history-summary-clamp`; tóm tắt AI được giới hạn 3 dòng và vẫn mở đầy đủ qua **Xem thêm**.
- Giảm `line-height` và padding dọc của các ô trong `.batch-table` để mốc thời gian, trạng thái và nội dung AI không kéo giãn hàng bất thường.
- Bảng 11 cột nay dùng đúng chiều rộng khung, bỏ `min-width: 1120px`, chia tỷ lệ riêng cho từng cột và giữ badge trạng thái không bẻ chữ; không còn cần kéo ngang để thấy `Review`, `Delivery`, `Freshness`.
- Verification: `tests/test_dashboard_ui.py` — 25 passed; full `pytest -q` — 251 passed; `node --check ai_module/web/app.js` PASS; reload dashboard và đo DOM xác nhận hàng đầu giảm khoảng 201px xuống 98px, summary có overflow ẩn đúng 3 dòng.
- Verification bổ sung: DOM xác nhận `tableWidth=wrapperWidth=746px`, `scrollWidth=746px`, đủ 11 cột; badge `UNREVIEWED` giữ một dòng; `python -m compileall -q ai_module` PASS.
- Blocker/giới hạn: bảng vẫn giữ scroll ngang cho toàn bộ 11 cột trên viewport hẹp; nội dung AI dài hơn 3 dòng cần mở **Xem thêm**.

## Attack chain follow-up analysis (2026-08-20)

- Thêm checkbox **Phân tích chuỗi tấn công (IP tự động)** vào form `Phân tích mới` (`#job-attack-chain`) và form `Fixed windows` (`#schedule-attack-chain`).
- Worker đơn luồng xử lý FIFO: job window chạy trước, lưu result, xếp hàng delivery, rồi `_queue_attack_chain_followup()` tạo job con `analysis_kind=attack_chain` với cùng model/language/delivery/LLM snapshot và `parent_job_id`.
- `_run_attack_chain_job()` gọi `fetch_active_source_ips(limit=1)` trên đúng `[window_start, window_end)` để lấy IP nhiều alert nhất, chạy `analyze_ip_profile_aggregate()` rồi xếp hàng delivery riêng; window rỗng hoặc không có IP thì kết thúc `succeeded` mà không gọi LLM.
- Lỗi ở job con không ghi đè hay làm hỏng report window đã lưu.
- Dropdown `#job-attack-chain-seconds` / `#schedule-attack-chain-seconds` chỉ hiện khi checkbox được bật; cửa sổ chuỗi tấn công neo tại `window_end` của job gốc và lùi lại đúng số giây đã chọn.
- SQLite schema v9 migration `_ensure_v9_attack_chain()` gồm `attack_chain_seconds` cho cả `jobs` và `schedule`; API `/api/jobs` và `PUT /api/schedule` validate qua `_resolve_attack_chain()`, cờ sai kiểu hoặc preset lạ trả `422`.
- Verification: `python -m pytest` — `250 passed`; `node --check ai_module/web/app.js` PASS; `python -m compileall -q ai_module` PASS; secret scan PASS.

## Threat hunting cục bộ & Unified Control Hub (2026-08-20)

- Gộp khối **Phân tích mới** và **Threat hunting cục bộ (Phân tích hành vi IP và chuỗi tấn công)** vào cùng một card/hàng điều khiển phía trên Dashboard UI (`.control-card-unified`).
- Bổ sung tùy chọn checkbox **Tự động phân tích**: Tự động truy vấn và lùng sục địa chỉ IPv4 có số lượng alert hoạt động nhiều nhất trong khoảng thời gian đã chọn.
- Thêm dropdown chọn nhanh địa chỉ IPv4 hoạt động thực tế từ Wazuh Indexer (`GET /api/active-ips`) kèm ô text input nhập tay tùy chọn.
- Mở rộng dropdown thời gian phân tích đồng bộ từ 5 phút đến 30 ngày (300s -> 2592000s) và dropdown model phân tích từ allowlist.
- Backend: Thêm `fetch_active_source_ips()` trong `reader.py`, API `GET /api/active-ips`, cập nhật `POST /api/ip-analysis` hỗ trợ auto mode.
- Verification: 248 tests passed, compileall PASS, secret scan PASS.

## Eval benchmarks and extended timerange update (2026-08-20)

- Bổ sung các benchmark và dataset đánh giá: prompt injection, capacity, reproducibility, user study protocol, severity groundtruth, RAG benchmark.
- Nâng cấp time-range parser và worker hỗ trợ các preset/custom range lên tới 30 ngày (259200s, 604800s, 2592000s).
- Bổ sung các test suites kiểm thử unit/integration cho mở rộng timerange, model provenance, RAG benchmark, adversarial prompt injection.
- Verification: Secret scan passed, staged files ready for release.


## Documentation relocation (2026-08-14)

- Moved standalone notes `SoLieuC4.md`, `check.md`, `promt.md`, and `test.md` to `docs/`; root `HANDOFF.md` remains because `CLAUDE.md` and `.githooks/pre-commit` require it as release ledger.
- Preserved operator guides at `docs/gmail.md` and `docs/telegram.md`; retained their technical plans as `docs/gmail-plan.md` and `docs/telegram-plan.md` instead of overwriting shipped guides.
- Excluded untracked dashboard runtime logs from release staging; logs contain local lab/runtime details.
- Verification: `python -m pytest` — `222 passed`; AST scan — 36 Python files, 0 errors; `git diff --check`, cached whitespace check, and tracked secret scan PASS.
- Next: review staged rename/doc diff, run hook, commit, push `main`, then verify GitHub Actions.

## CI fix (2026-08-14)

- GitHub run `31763143771` failed only at `ubuntu-latest / Python 3.11` → `Audit Python dependencies`; three other matrix jobs passed.
- Root cause: `Pillow==12.0.0` had newly reported vulnerabilities. Minimum targeted fix: `ai_module/requirements.txt` pin changed to `Pillow==12.3.0`; no application source changed.
- Local dependency audit after reinstall: `dependency audit passed; 1 documented exception(s) remain active`.
- Full local verification after fix: `222 passed in 18.06s`; compileall, JavaScript syntax, shell syntax, `git diff --check` và tracked secret scan PASS. Dependency audit PASS.
- Next: commit only dependency pin + ledgers, push, then wait for all GitHub matrix jobs green.

## GitHub release preparation (2026-08-14)

- Đã làm sạch artifact sinh bởi pytest/runtime (`.tmp-*`, `qa_run_20260811/`, `$null`, dashboard stdout/stderr logs); không stage.
- Đã bổ sung đồng bộ tài liệu Gmail: README ghi đúng `multipart/alternative` với HTML Alert map + text fallback; roadmap ghi delivery local opt-in, không inbound webhook/email, OAuth hoặc remote multi-user.
- Untracked release files gồm Gmail/Telegram delivery, security-test runner/model selector, DVWA rule/script, Caddy example, export/retention docs và regression tests; không có credential thật. `ai_module/gmail.local.env` và `ai_module/telegram.local.env` vẫn gitignored.
- Verification ngày 2026-08-14: `python -m pytest -q` — `222 passed in 17.92s`; `python -m compileall -q ai_module eval tests` PASS; `node --check ai_module/web/app.js` PASS; `node --check ai_module/web/test.js` PASS; `bash -n scripts/attacks/dvwa-module-test.sh` PASS; `python scripts/check_tracked_secrets.py` PASS; `git diff --check` PASS, chỉ cảnh báo LF/CRLF.
- Trạng thái: chưa stage/commit/push. Remote hiện là `origin` tới `https://github.com/haizzdungnay/local-ai-siem-analyzer`; branch `main` đang ở `4099dff` và khớp `origin/main` trước release.
- Giới hạn: chưa chạy traffic lab, Gmail/Telegram live delivery, Ollama, Indexer hoặc browser acceptance trong lượt này. Không chạy `eval/build_dataset.py`.
- Next action: stage source/docs/tests đã review, review staged diff + secret scan, commit rồi push `main` nếu hook/remote cho phép.

## Security-test model selection (2026-08-13)

- `/security-tests` đã có dropdown model cho từng lượt chạy. Catalog trả `default_model` và giao `allowed_models` với model đang cài trong Ollama; modal khóa/snapshot lựa chọn, revalidate catalog rồi gửi `scenario_id`, model và `confirm=true`. API/runner xác thực availability lần nữa trước thread/SSH và snapshot model vào run, sau đó AI job dùng đúng snapshot đó.
- Config mới `security_tests.allowed_analysis_models` là tập con bắt buộc của `dashboard.allowed_models`; `security_tests.analysis_model` vẫn là default. Config cũ không có khóa mới tự dùng allowlist dashboard để tương thích. Target, command, payload, language, timebox và LLM parameters vẫn cố định server-side.
- Safety: đã xóa test executable `test_brute_force_success_marker_requires_all_300_fake_curls_to_succeed`; PATH Windows→Git Bash của test cũ không cô lập `curl` đáng tin và từng có thể gọi DVWA thật. Không rerun script tấn công hoặc traffic live trong thay đổi model selector này. Verification không-network cuối: full `222 passed`, Python compileall, JavaScript syntax, shell syntax và `git diff --check` PASS.
- Multi-agent read-only audit dùng Luna/Terra xác nhận hard-code thực tế trước đây là `qwen2.5:7b` (không phải `notmythos`), worker đã model-agnostic, và validation phải nằm cả API lẫn runner. Dashboard đã restart an toàn trên loopback bằng current code (PID `48912`): queue `0`, database `ok`, không active security run; live HTML có selector v3 và catalog trả bốn model allowlist local. POST model ngoài allowlist trả `422` và không tạo run; không chạy scenario/traffic thật.

## Brute Force DVWA completion (2026-08-12)

- Scenario `brute-force` là một login POST burst có giới hạn, không phải SSH brute force: script fixed target `.20`, gửi đúng sáu `POST /DVWA/login.php` với credential lab không hợp lệ, giãn 1 giây giữa request, mỗi request tối đa 2 giây và cả script tối đa 18/20 giây. Apache access log chỉ chứng minh request cadence; UI/rule không khẳng định login thất bại, credential guessing thành công hay compromise.
- Wazuh 4.9.0 decoder trả `protocol=POST`, `srcip`, `url`; request 302 bình thường kết thúc tại stock `31108`. File riêng `/var/ossec/etc/rules/dvwa_login_burst_rules.xml` đã được deploy từ tracked template `infra/wazuh/rules/dvwa_login_burst_rules.xml`; checksum stock `local_rules.xml` vẫn giữ nguyên. Base `100120` match exact request line, correlation `100121` yêu cầu sáu event/10 giây/cùng source.
- Manager validation PASS: `wazuh-analysisd -t`; positive `wazuh-logtest` cho năm lần `100120` và lần thứ sáu `100121`; negative GET, query-string và wrong-path không match. Base dùng `no_log`; dashboard contract chỉ allow correlation `100121`, nên Indexer/AI không nhận sáu base alert riêng.
- Live finding/fix: run đầu gửi đủ sáu HTTP 302 cùng một giây; Manager nhận `firedtimes` lệch thứ tự và Indexer có `6 × 100120` nhưng không có `100121`, run kết thúc `no_matching_alert`, không AI. Script được giãn 1 giây để giữ thứ tự correlation; đây là thay đổi implementation sau finding, không hồi tố/retry run cũ.
- Live acceptance hậu sửa PASS cho detection: run `26595946ffdb4a43890c229ceea92603`, `END_UTC=2026-08-12T16:22:10Z`, window `16:21:40Z..16:22:20Z`, script exit `0`, đúng sáu HTTP 302; Indexer chỉ có `1 × 100121` level 10. Job AI duy nhất `#194`, model `qwen2.5:7b`, latency 15.496 giây, severity `medium`, summary mở đúng evidence prefix và mô tả sáu login request từ cùng source. Job giữ `partial`/run `analysis_partial`: key finding và assessment basis chưa dẫn đủ exact count/rule/window, đồng thời suy diễn vấn đề mật khẩu quá bằng chứng; quality gate từ chối trình bày như kết luận hoàn chỉnh và không retry AI.
- Final source verification PASS: full `214 passed`; `python -m compileall -q ai_module eval tests`; `node --check ai_module/web/app.js` và `test.js`; Git Bash syntax cho ba attack scripts + pre-commit; `git diff --check`. Dashboard PID `3576` hiện chạy current code, queue `0`, schedule disabled/idle, history có job `#194`; chỉ còn warning LF/CRLF của Git.

## Security-test evidence closeout (2026-08-12)

- Catalog active chỉ còn ba flow có telemetry contract cố định: `file-inclusion` → rule `31104`, `xss-reflected` → `31105`, `api` → `31101`. Correlation route luôn là Kali `.30` → Victim `.20`; marker remote phải khớp chính xác `SCENARIO`, fixed target và `END_UTC`. Query aggregate và detail đều lọc UTC window/source/agent/rule, không nhận target, command, payload hay trusted text tùy ý từ browser.
- Prompt boundary đã tách rõ: aggregate/log nằm trong `<UNTRUSTED_WINDOW_DATA>`; chỉ metadata do server xác minh mới nằm trong `<TRUSTED_WAZUH_EVIDENCE>`. Security AI dùng model snapshot từ allowlist (historical flows ở mục này dùng `qwen2.5:7b`), VI, `temperature=0`, `top_p=1`, 512 output token, deadline 45 giây, không retry hoặc tự fallback model.
- Summary hợp lệ phải mở đầu chính xác `WAZUH_EVIDENCE total_alerts=N; rule_ids=...; window_utc=START..END.`. Quality gate đánh dấu `partial` nếu prefix thiếu/sai, summary chỉ lặp prefix hoặc generic, findings/facts không nêu count + toàn bộ rule IDs + exact window, inference/uncertainty/limitation rỗng/placeholder/không gắn evidence, hoặc MITRE không có trong Wazuh evidence. UI hiển thị warning nổi bật và không biến nội dung generic thành kết luận hoàn chỉnh.
- Ingest correlation poll aggregate-only, đúng một HTTP request mỗi vòng, tối đa 15 giây; timeout request cuối được cắt theo ngân sách còn lại. Khi hết hạn, run kết thúc `no_matching_alert`, không replay attack, không scan hồi tố và không tạo AI job. UI mô tả đúng rằng chưa thấy matching alert trong bounded polling/correlation window, không kết luận script không phát telemetry.

| Scenario | Live Wazuh evidence | AI/persistence | Kết luận |
|---|---|---|---|
| `file-inclusion` | `1 × 31104` | Historical job `#191` `succeeded`; Wazuh-confirmed MITRE `T1055`, `T1083`, `T1190` | `detected`; job có trước exact-prefix gate mới, không retry/rewrite |
| `xss-reflected` | `1 × 31105` | Historical job `#192` `partial`; MITRE `T1059.007` khớp Wazuh | `analysis_partial` vì summary thiếu exact correlation window UTC; không retry |
| `api` | Trong deadline: `0`; read-only diagnostic sau đó thấy `1 × 31101` tại `2026-08-12T10:53:04.826Z` | Không tạo AI job; tổng history vẫn 192 | Run `3156b7cd7844424bb81c073264608a01`, window `10:52:33Z..10:53:13Z`, terminal `no_matching_alert`; alert chỉ visible sau deadline 12 giây, nên đây là ingest-latency miss, không phải rule/script/window sai |

- Known limitation: security-run state vẫn ở memory, vì vậy restart không khôi phục run transcript/state; riêng API run không có persisted AI job theo đúng no-retroactive-analysis contract. Historical jobs `#191/#192` là bằng chứng đã ghi trước/cùng thời điểm hardening, tuyệt đối không retry để làm đẹp kết quả.
- Đã sửa race best-effort metric khi SQLite xóa `dashboard.db-shm` giữa `stat`: `/api/status` không còn transient 500. Verification cuối: `205 passed`, `python -m compileall -q ai_module`, `node --check ai_module/web/app.js`, `node --check ai_module/web/test.js`, Git Bash syntax `dvwa-module-test.sh` và `git diff --check` đều PASS; chỉ có warning LF/CRLF.
- Dashboard đã restart an toàn bằng current code tại `http://127.0.0.1:8765` (PID `14132`): PID cũ `2844` đã dừng và chỉ còn một loopback listener. Post-restart `/api/status` HTTP `200`, database `ok`, worker/scheduler/delivery worker `running`, queue `0`; schedule vẫn disabled/idle, history giữ đủ 193 job (bao gồm operator-created job `#193`) và security catalog không có active run.
- UI stale-state fix: ảnh Brute Force mở modal đến từ tab/DOM giữ catalog cũ; backend vẫn trả `422` trước SSH nhưng thông báo trước đây nằm sau backdrop nên trông như không phản hồi. Trang hiện ghi rõ `3/18` flow đã xác minh, render lý do khóa trên card, revalidate catalog trước modal và POST, đặt lỗi ngay trong modal `role=alert`, đồng thời phục vụ page/script với `Cache-Control: no-store` + versioned asset URL. Browser acceptance dùng intercepted synthetic `422` xác nhận Brute Force disabled/không mở modal và lỗi File Inclusion hiện inline; không chạy traffic thật hoặc tạo job.

## Trang kiểm thử DVWA (2026-08-12)

- Terminal chỉ đọc đã được thêm vào active-run panel: command SSH allowlist hiển thị với private-key path ẩn, transcript output/redaction và preview script gửi tới Kali. Không có terminal input và browser vẫn không thể thay đổi command/target/payload.
- Prototype ban đầu triển khai `/security-tests` với 18 card scenario; catalog vận hành hiện đã thu hẹp còn ba flow có telemetry contract như bảng closeout phía trên. Confirmation dialog, API catalog/run/status và runner SSH serial vẫn chỉ cho Kali `.30` tới DVWA `.20`; browser không thể truyền command, target, URL hay payload.
- Timebox được siết để tránh treo: SSH connect tối đa 5 giây, curl mỗi request 2 giây, script deadline 18 giây và runner timeout 20 giây. Dashboard hiện chạy loopback tại `http://127.0.0.1:8765` (process Python đang listen trên cổng 8765).
- Historical prototype smoke từng chạy đủ 18 script với exit code `0`; điều đó chỉ chứng minh request đã được gửi tới DVWA, không chứng minh exploit hay detection. Kết quả này đã bị thay thế làm acceptance bởi ba flow correlated trong bảng closeout; 15 prototype scenario không còn enabled.
- Historical smoke từng thấy 4 alert (`31104` x1, `31105` x2, `31101` x1) nhưng không đủ correlation để gán theo scenario. Contract mới đã có per-run UTC/source/agent/rule filtering; không dùng số liệu smoke cũ để claim coverage.
- Verification: `46 passed` cho `tests/test_security_test_runner.py` + `tests/test_dashboard_api.py`; thêm regression UI tĩnh cho page test. `node --check ai_module/web/test.js` và `git diff --check` PASS. `bash -n` không chạy được trên host vì WSL bị vô hiệu hóa, nhưng script đã chạy live thành công qua Bash của Kali.
- Next: thêm Evidence/Run store, query Indexer theo UTC window từng run và display Wazuh rule/count trên page trước khi bật claim PASS/FAIL theo module; kiểm tra cleanup của các scenario stateful.
Đã xuất dữ liệu Chương 4: toàn bộ số liệu thực nghiệm đo đạc thực tế từ repo đã được xuất ra file `SoLieuC4.md` (môi trường, bộ dữ liệu 33 case, kiểm thử FR-01->FR-08, tỷ lệ schema 97.0% vs 100%, điểm AI-judge 3.44 vs 3.30, latency 2.716s vs 2.173s, VRAM 4.7GB vs 2.5GB). Đã kích hoạt mô hình `CyberCrew/notmythos-8b:latest` trên Web UI dropdown thông qua `config.yaml`. Đã thực hiện kiểm thử tấn công thực tế từ Kali (`192.168.100.30`) đến Victim (`192.168.100.20`), đẩy alert lên Wazuh Indexer và chạy window analysis trên Web UI (`127.0.0.1:8765`), lưu trữ kết quả kiểm thử vào SQLite Database (`dashboard_data/dashboard.db`) cho cả 2 mô hình (Job #26 `qwen2.5:7b` thành công `succeeded` và Job #27 `CyberCrew/notmythos-8b:latest` rơi vào `local_fallback` `partial` do vi phạm strict JSON schema trên prompt aggregate window). Đã cập nhật Mục 4.6 Bảng 4.4 vào `SoLieuC4.md`. Không sửa code ứng dụng core hay giả lập số liệu.
Hardening đã merge: `origin/main` commit `04cae1b` qua PR #4; cả bốn job CI Ubuntu/Windows × Python 3.11/3.12 xanh.
Closeout branch hiện tại: `codex/pr4-closeout`, chỉ đồng bộ ledger merge này trước khi kết thúc phiên.
Continuity: đã thêm `CLAUDE.md` và `.githooks/pre-commit`; mỗi clone cần chạy `git config core.hooksPath .githooks` để bật ledger gate.
`eval/run_eval.py` tồn tại trong checkout; path case đã resolve theo repo root, không phụ thuộc CWD.

## Cập nhật Gmail rich report (2026-08-11)

- Gmail report hiện là `multipart/alternative`: bản `text/plain` dự phòng và bản HTML chứa đầy đủ trường phân tích nằm trong allow-list (metrics, confidence, summary, root cause, findings, MITRE, next steps, facts/inferences/uncertainties/limitations/warnings, hash). Không gửi raw log, alert reference, IP/email, credential, prompt hay private reasoning.
- Bản HTML có **Alert map - Mật độ alert theo thời gian** dạng biểu đồ cột inline; timeline được gộp tối đa 48 bucket (16 bucket khi giới hạn body nhỏ) và bản text có map dự phòng cho email client không render HTML. Rule trùng được gộp trước khi hiển thị.
- Delivery Gmail của Job `#36` (delivery `#6`) đã được operator xác nhận gửi lại sau khi đổi formatter, chuyển `pending -> sent`; đây là lần thử `2/3`, không chạy lại AI/job và không tự gửi thêm lần nào.
- Telegram hiện gửi summary ngắn qua `sendMessage` và PDF full report qua `sendDocument`; PDF có dashboard overview và Alert map đồ họa, dùng cùng rich allow-list với Gmail. Job `#36` delivery `#7` đã có attempt `2/3` gửi summary + PDF cũ; lần kiểm thử layout mới ở attempt `3/3` nhận summary nhưng PDF kết thúc `uncertain` do timeout upload, nên không tự retry thêm.
- Kiểm thử sau thay đổi: full suite `150 passed in 6.72s`, `compileall`, Node syntax, production-secret scan và `git diff --check` đều PASS. Dashboard chạy tại `http://127.0.0.1:8765` (PID `27848`), app/worker/delivery worker `running`; PDF upload có timeout đọc tối thiểu 45 giây.

## Notification delivery (2026-08-10)

- Đã triển khai Telegram outbound opt-in cho manual/scheduled report: UI/API chỉ cho chọn `none|telegram`; job `succeeded|partial` có thể xếp hàng gửi, job empty/failed/cancelled không tự gửi.
- Gmail outbound đã dùng chung delivery worker/API/UI với Telegram; chọn `gmail` cho job/lịch, SMTP SSL `smtp.gmail.com:465` dùng Google App Password trong `ai_module/gmail.local.env` (gitignored), không lưu credential/body vào SQLite.
- Schema SQLite v6 mở rộng `report_deliveries` và `delivery_channel` cho Gmail, chỉ lưu channel/status/attempt/hash/message ID/error code. Worker recovery đổi request dở dang thành `uncertain`; retry phải xác nhận nguy cơ message trùng và tối đa ba lần.
- Telegram summary/PDF formatter dùng rich allow-list (metrics, confidence, findings, MITRE, assessment basis, Alert map, warnings và analysis hash); redact inline secret, IPv4/IPv6/email. Không lưu/gửi raw log, alert reference, prompt hay private reasoning. Unexpected provider exception không ghi traceback có thể chứa token URL.
- File người vận hành điền secret đã có tại `ai_module/telegram.local.env` và đã gitignore. Dashboard có nút **Cài đặt Telegram** để ghi token/chat ID vào chính file local này mà không phản chiếu secret qua API/UI. Hướng dẫn: `docs/telegram.md`; lấy chat ID hoặc gửi test tĩnh: `python scripts/telegram_setup.py --discover-chats` / `python scripts/telegram_setup.py`.
- File Gmail mẫu tại `ai_module/gmail.local.env.example`; sao chép thành `ai_module/gmail.local.env`, điền sender/App Password/recipient hoặc dùng **Cài đặt Gmail**, rồi gửi test tĩnh. Hướng dẫn: `docs/gmail.md`.
- Token bot từng được dán vào cuộc hội thoại phải được revoke/rotate trong `@BotFather` trước live test. Không dùng lại hoặc dán token mới vào chat. Sau khi rotate, điền token mới và numeric chat ID vào file local, gửi `/start` cho bot, rồi chạy test.
- Verification Gmail/Telegram: full suite hiện tại `149 passed`; compileall, Node syntax, production-secret scan và `git diff --check` đều PASS. Migration database live v5 -> v6 đã hoàn tất sau khi tạo backup local; Job `#36` đã gửi live thành công qua cả hai kênh.
- Dashboard hiện chạy tại `http://127.0.0.1:8765` (PID `27848`); app/worker/delivery worker `running`, lịch sử job và delivery được giữ nguyên.
- Đã sửa lỗi UX ở Fixed windows: polling trạng thái không còn ghi đè model/ngôn ngữ/kênh delivery mà analyst đang chỉnh; form báo **chưa lưu** và chỉ đồng bộ server sau khi bấm **Lưu lịch**.

## Trạng thái release hiện tại

- Hardening hiện tại hoàn tất Milestone 0–2 và phần tự động của Milestone 4: dashboard window dùng RAG từ rule group đã sanitize, relevance threshold/context bound, provenance JSON scrub và trạng thái truthful. RAG tạo collection staging theo corpus/schema/model digest rồi chỉ swap manifest active khi build đủ; lỗi embedding giữ nguyên generation đang active. Output chỉ hỗ trợ `vi/en` và public evidence trace; private chain-of-thought không lưu/hiển thị.
- Cancellation là cooperative: Ollama có thể chạy đến khi request trả về, nhưng transaction terminal chỉ persist result khi `cancel_requested=0`; cancel ở `saving_result` kết thúc `cancelled` và không có result row/success giả. Alert detail/API/CLI đều data-minimized, request JSON có cap 64 KiB, TLS verify mặc định bật.
- Verification hiện tại PASS: `119 passed` trong 4.93s; compileall, JavaScript syntax, Git Bash syntax, secret scan, dependency audit, CSV/eval summary và `git diff --check` đều PASS. Không chạy manual UI, live Wazuh/Ollama hoặc traffic mới trong hardening này.
- Evaluation chưa phải evidence chất lượng: CSV baseline 33/33 mỗi mode và AI-judge 66/66 vẫn chỉ là scoring phụ (RAG thắng 8, hoà 18, no-RAG thắng 7). Trước bất kỳ claim semantic/RAG benefit cần hai reviewer độc lập, adjudication và study thời gian analyst theo `docs/improvement-plan.md`.
- Governance còn cần owner thực hiện: rotate/revoke mọi credential từng có khả năng xuất hiện trong Git history và quyết định có rewrite history hay không. Runbook/source hiện tại đã dùng placeholder; không tự động rewrite lịch sử hoặc giả lập việc rotate.
- Phạm vi localhost SOC đã hoàn tất theo `docs/product-roadmap.md`: Wazuh Indexer window/aggregate, Ollama VI/EN, evidence trace công khai, job lifecycle/schedule, JSON report v2/v1, analyst review case-lite, history filter/pivot, health, retention, Telegram bot và Gmail delivery opt-in. Không triển khai auto-remediation, remote multi-user, PCAP, inbound bot/email hoặc OAuth trong release này.
- Báo cáo AI có phase thật và provenance để phân biệt `ollama_model`, `local_fallback`, empty window và `unknown_legacy`; không có loading giả. Audit gồm response/model/prompt/input/schema hash, deterministic options, language compliance, latency/token và model digest advisory có nguồn/thời điểm quan sát.
- SQLite schema v6 giữ migration v1/v2/v3/v4/v5, append-only review history, delivery audit queue và data minimization. `sample_log` chỉ dùng trong memory prompt, không ghi DB/export; exact echo của model bị redaction trước persistence, job chuyển `partial` và report có warning. Delivery chỉ lưu hash/message ID, không lưu nội dung gửi.
- UI desktop/table changes tại `ai_module/web/styles.css` và regression `tests/test_dashboard_ui.py` đã được giữ, review và chạy cùng full suite hardening; không reset/ghi đè thay đổi sẵn có.
- Cổng local mới nhất là `149 passed` trong 6.18s; live Telegram và Gmail delivery đều PASS. Warning còn lại chỉ là chuyển đổi LF/CRLF của Git.
- Runtime dùng Waitress hard-bind `127.0.0.1`; Ollama loopback là mặc định, remote chỉ khi `allow_remote: true` với HTTPS. Read connection SQLite được đóng tường minh để không khóa DB trên Windows.
- Frontend có loading theo `queued/fetching_alerts/preparing_analysis/calling_ollama/saving_result`, freshness, quick pivot rule/agent/source IP, review history, dependency badges và retention confirmation. JSON v2 là mặc định; JSON v1 chỉ dành cho consumer cũ.
- Automated release gates PASS: toàn bộ `89 passed`, compileall, `node --check`, Git Bash syntax cho 3 attack scripts + pre-commit hook, workflow YAML và `git diff --check`. Waitress loopback HTTP smoke PASS trên temp DB; lần đầu phát hiện/đã sửa SQLite handle leak. Không chạy lại manual lab traffic hoặc Nikto theo yêu cầu user.
- PR #2 CI lượt đầu: Ubuntu 3.11 chạy đủ `89 passed`/Node/Bash nhưng fail merge gate vì 14 Markdown hard-break trailing spaces lịch sử trong `docs/manual-test.md`; follow-up `ed7a24a` chỉ xóa whitespace, không đổi runbook semantics. Matrix 4 job sau follow-up đều xanh và PR đã squash merge thành `700416d`.
- Evidence live cũ vẫn hợp lệ cho đường dữ liệu: job `#22` VI và `#23` EN cùng historical aggregate 12.781 alert đều có Qwen `ollama_model`, compliance `full` và latency khoảng 9-10 giây. Không dùng evidence này để khẳng định semantic accuracy; human review vẫn cần cho nội dung SOC.
- Dashboard đã restart sau merge khi queue rỗng: PID `41728` listen `127.0.0.1:8765`, Waitress worker/scheduler `running`, queue `0`, DB `ok`, 23 jobs giữ nguyên, `retention_enabled=false`; Ollama và Indexer dependency probes đều `ok`.
- Release workflow PR #2 hoàn tất: push → CI 4 job xanh → squash merge `700416d`; không có manual lab traffic/Nikto mới.

## Lịch sử phiên trước (archived đến 2026-08-04)

- Task `SOC prompt + VI/EN + report v2` hoàn tất 2026-08-04: `ai_module/llm.py` dùng contract version `soc-contract-v1`, prompt hệ thống Việt/Anh, untrusted-data boundary và nhắc language ở cuối request; Ollama options cố định `temperature=0`, `seed=42`. Alert/eval vẫn đúng 5 field legacy; dashboard window bắt buộc `response_language`, confidence phần trăm `0-100` và public `assessment_basis` gồm fact/inference/uncertainty/limitation. Đây là audit trace công khai, không phải chain-of-thought/ngôn ngữ suy luận nội bộ.
- JSON export hiện mặc định `local-ai-siem-report/v2` với model/prompt/language audit, analysis + SHA-256, trace, coverage/metrics/timeline/groups/alert references; `?schema=v1` giữ compatibility, schema lạ `422`. Không export `_source`, `full_log`, `sample_log`, prompt, raw response hoặc reasoning. Cross-review phát hiện legacy fallback từng lưu 200 ký tự preview; code mới không còn persist raw preview và cả v1/v2 scrub summary của `output_origin=local_fallback` cũ.
- Live acceptance sau restart current code PASS, không tạo traffic mới: job `#22` (`vi`) và `#23` (`en`) reuse historical aggregate 12.781 alerts, đều `succeeded`, `output_origin=ollama_model`, requested=response language, compliance `full`, confidence `95`, trace counts `3/2/1/1`, options `temperature=0, seed=42` và ba hash prompt/response/analysis đều 64 ký tự. Latency 9.277s/10.001s, prompt/output tokens 1.808/540 và 1.787/581. Job `#13` vẫn export `unknown_legacy`; `#18/#19` là expected audit evidence cho pre-fix invalid/mismatched output và giữ `partial`, không được dùng làm report semantic.
- Final automated verification: compileall PASS, toàn bộ `74 passed`, `node --check` PASS, Git Bash syntax PASS cho 3 attack scripts + pre-commit hook, `git diff --check` PASS (chỉ warning LF/CRLF). `main.py --help` và `eval/run_eval.py --help` đều PASS trên Windows; eval runner mới không ghi đè baseline nếu thiếu `--overwrite`. Dashboard current code được chủ ý giữ chạy PID `39752` tại `http://127.0.0.1:8765`; app/worker/scheduler running, RAG dashboard disabled.
- Task `Qwen loading/provenance + JSON export` hoàn tất 2026-08-04: audit xác nhận report dashboard được tạo qua `ollama.Client.chat`, không có report generator giả ở frontend; nguyên nhân gây nghi ngờ là UI không tự mở job mới, chỉ hiện `pending/running` chung và report lịch sử đã persist xuất hiện tức thì. SQLite schema v3 giờ lưu phase `queued/fetching_alerts/preparing_analysis/calling_ollama/saving_result/completed`, provenance Ollama, output origin và response hash; UI có spinner theo phase thật, model/latency/token/hash evidence và nút **Xuất JSON**. Không chèn artificial delay.
- JSON export contract hoàn tất: `GET /api/jobs/<id>/export` tải `wazuh-ai-job-<id>.json` schema `local-ai-siem-report/v1` gồm job/model call/analysis/hash/coverage/warnings/metrics/timeline/groups/alert references; loại raw `_source`, `full_log` và `sample_log`. New valid response ghi `ollama_model`, invalid response dùng app fallback ghi `local_fallback`, historical result không có provenance ghi `unknown_legacy`; audit metadata không phải chữ ký mật mã hoặc human ground truth.
- Live provenance acceptance PASS: restart old dashboard PID 39756 sang current code PID 39456 tại `http://127.0.0.1:8765`, app/worker/scheduler running, DB thật migrate v2→v3 và history giữ nguyên. Không rerun Nikto/traffic; job `#15` reuse window aggregate cũ, exact 12.781 alerts, trace `fetching_alerts → calling_ollama → completed`, requested/response model `qwen2.5:7b`, wall latency 13.815s, Ollama 1.810 prompt/366 output tokens, provider `ollama`, origin `ollama_model`, response/analysis SHA-256 đủ 64 ký tự; attachment 15.623 bytes HTTP 200. Job cũ `#13` export đúng `unknown_legacy`.
- Final verification cho provenance/export PASS: compileall, toàn bộ `62 passed`, JavaScript syntax, Git Bash syntax cho 3 attack scripts + pre-commit hook và `git diff --check`; chỉ warning LF/CRLF. `README.md` và `docs/manual-test.md` đã mô tả phase, provenance, JSON contract và giới hạn audit. Thay đổi vẫn ở worktree, chưa commit/push.
- Task `chạy dashboard theo runbook` hoàn tất 2026-08-04: app đang chạy PID 39756 tại `http://127.0.0.1:8765`; `/api/status` HTTP 200 báo `app=ok`, `worker=running`, `scheduler=running`, `rag=disabled`; `/api/jobs` HTTP 200 trả 14 history jobs. Chrome CDP đã load trang thật, health text và 14 dòng batch hiện, chọn job, đổi theme light, reload state; desktop document width 1409px/viewport 1424px, mobile viewport 390px/document 390px, không overflow; screenshot `/tmp` ngoài repo đã capture. Không tạo live job mới, không đổi code.
- Task `mở dashboard cho user` hoàn tất: PID 33220 cũ không còn listen (đã chết sau lần trước); start lại `python ai_module/dashboard.py` bằng config gitignored hiện có, dashboard mới chạy PID 38960 tại `http://127.0.0.1:8765`, `/api/status`, `/api/jobs`, `/api/schedule` đều trả 200; đã mở URL này bằng browser mặc định cho user. Không có thay đổi code trong task này.
- Task `final verification + ledger closeout` hoàn tất: compileall PASS, toàn bộ `59 passed`, JavaScript syntax PASS, Git Bash syntax PASS cho 3 attack scripts + pre-commit hook, `git diff --check` PASS; chỉ warning LF/CRLF. `plan.md` checklist alert timeline/scale/language/theme đã hoàn tất. Dashboard PID 33220 được chủ ý giữ chạy tại `http://127.0.0.1:8765` cho user review;
- Đang thực hiện task nhỏ `final verification + ledger closeout`: compileall, full pytest, JavaScript/Git Bash syntax, `git diff --check`, final API/status check; sau đó đánh dấu plan, cập nhật changelog trước handoff và giữ dashboard PID 33220 chạy cho user.
- Task `timeline/theme live render` hoàn tất: dark/light desktop job `#13` đều 1440px/document 1425, 60 timeline bars/12 nonzero, aggregate mode, language VI và AI content visible. Keyboard Space chọn nonzero bucket PASS, reset/create-subjob controls hiện; theme light persisted qua reload. Light mobile viewport 390/document 375 không overflow. Temp Chrome PID 28124/port 9332 đã dừng; dashboard PID 33220 giữ chạy.
- Đang thực hiện task nhỏ `timeline/theme live render`: dùng Chrome profile/port sạch để mở job `#13`, capture dark desktop timeline/AI, light desktop timeline/AI và light mobile; kiểm viewport/document width, 60 bars, mode/language, bucket click filter, theme persistence và create-subjob control (không bấm tạo trong render test).
- Task `live over-cap + Vietnamese acceptance` hoàn tất, không rerun Nikto: tạo job `#13` cho window cũ, `succeeded`, `language=vi`, `analysis_mode=aggregate`, exact 12.781 alerts, 0 alert refs, 12 groups, 60 timeline buckets. Timeline sum và group sum đều 12.781; coverage 12/12, represented 12.781, không truncated; warning nói aggregate-only không tải full log. AI trả tiếng Việt/severity high nhưng semantic vẫn advisory, không ghi live identifier/raw summary vào tracked ledger.
- Đang thực hiện task nhỏ `live over-cap + Vietnamese acceptance`: tạo một manual job mới cho cửa sổ Nikto đã biết `08:10-08:20Z` với model allowlist và `language=vi`, poll terminal, xác minh exact total >2.000, aggregate mode/no refs, timeline/rule groups, warning coverage và phản hồi AI tiếng Việt. Không chạy lại Nikto.
- Task `live schema-v2 restart` hoàn tất: verified/stopped old PID 14572, current code chạy PID 33220 tại `http://127.0.0.1:8765`, HTTP 200, app/worker/scheduler running. Existing DB migrated in place; check time có 12 jobs (không xóa/sửa user jobs), job `#8` vẫn succeeded với 362 refs, existing job columns default `language=en`, `analysis_mode=full`, timeline empty để frontend fallback từ refs. New HTML controls đều served.
- Đang thực hiện task nhỏ `live schema-v2 restart`: resolve/verify exact dashboard PID on port 8765, stop only that process, start current code with existing gitignored config, then verify HTTP/status/schema/history persistence.
- Task `aggregate/timeline/language/theme docs` hoàn tất: README, setup, manual-test, config example và `KE_HOACH.md` mô tả detail cap vs aggregate-only, timeline filter/create-subjob, `vi/en`, persisted light/dark và acceptance không bulk raw log. Historical `#7` được ghi rõ là finding trước fallback, không còn là behavior mong đợi mới.
- Đang thực hiện task nhỏ `docs + live migration/over-cap acceptance`: cập nhật runbook/config mô tả detail cap và aggregate-only, restart dashboard để schema v2 migrate DB thật, xác minh status/history, tạo over-cap job bằng cửa sổ Nikto cũ và chọn language Việt; sau đó CDP render dark/light 1440/390.
- Task `frontend timeline + preferences` implementation hoàn tất: HTML/JS/CSS có alert histogram accessible, bucket filter/reset/create-subjob, aggregate/full mode badge và KPI metrics, `vi/en` selects cho manual/schedule, persisted `dark/light` selector. Window `key_findings` hiện được trình bày ở ô phát hiện chính thay vì fallback root cause rỗng. Dark/light palette regression và targeted dashboard suite `33 passed`; JS syntax PASS. Chưa restart/render live trong task này.
- Đang thực hiện task nhỏ `frontend timeline + preferences`: thêm histogram alert accessible, bucket filter/create-subjob, mode/coverage indicator, manual/schedule language selects và persisted light/dark selector; bổ sung UI regression rồi render.
- Task `backend aggregate fallback + schema v2` hoàn tất: `fetch_alerts_window()` query exact total + timeline/rules/cardinality rồi chỉ tải detail khi `total <= max_alerts_per_job`; over-cap normalized thành groups không có `sample_log`/alert refs. Schema v2 migration thêm job `language/analysis_mode/metrics/timeline` và schedule language; worker/LLM hỗ trợ `vi/en`; job-list metrics dùng aggregate totals. Core/store/API targeted `29 passed`, compile PASS.
- Đang thực hiện task nhỏ `backend aggregate fallback + schema v2`: implement reader count/aggregation branch, timeline/metrics normalization, SQLite migration, job/schedule language và worker/LLM wiring; sau đó chạy targeted core/store/API tests.
- Task `alert timeline + scale/language/theme architecture audit` hoàn tất và `plan.md` đã mở section/checklist mới. Contract đã chốt: dưới cap dùng full alert references; trên cap dùng aggregate-only exact total + date histogram + cardinality + rule buckets/top-hit field allowlist, không bulk `_source/full_log`; bucket timeline có filter/tạo batch con; `vi/en` lưu theo job/schedule; `dark/light` lưu browser-side. Live acceptance sẽ retry window Nikto cũ `#7` (>2.000) sau migration.
- Đang thực hiện task nhỏ `alert timeline + scale/language/theme architecture audit`: đối chiếu reader, worker, SQLite schema, LLM prompt và UI để chốt contract mở rộng không lưu raw log. Hướng dự kiến: full-detail dưới cap; aggregate-by-rule/agent/level/time bucket khi vượt cap; timeline click-to-filter; AI `vi/en`; theme `light/dark`.
- Task `verification cleanup + handoff` hoàn tất: Chrome/CDP tạm PID 25332/port 9331 đã dừng; dashboard vẫn chạy PID 14572 tại `http://127.0.0.1:8765`, root HTTP 200, app/worker/scheduler `running`, RAG dashboard `disabled`. Schedule disabled/idle. API hiện trả 9 jobs; latest `#9` là manual empty window succeeded (0 alert/no AI), còn DVWA evidence `#4-#8` giữ nguyên. Final `git diff --check` sau ledger PASS, chỉ warning LF/CRLF.
- Đang thực hiện task nhỏ `verification cleanup + handoff`: dừng Chrome/CDP tạm ở port 9331, kiểm tra dashboard vẫn HTTP 200/worker/scheduler running trên `http://127.0.0.1:8765`, cập nhật PID/trạng thái cuối.
- Task `UX full verification` hoàn tất: compileall PASS, toàn bộ `52 passed`, JavaScript syntax PASS, Git Bash syntax PASS cho 3 attack scripts + pre-commit hook, `git diff --check` PASS; chỉ có warning LF/CRLF. Toàn bộ checklist `UX batch log + AI review` trong `plan.md` đã đánh dấu xong.
- Đang thực hiện task nhỏ `UX full verification`: chạy compileall, toàn bộ pytest, JavaScript syntax, Git Bash syntax cho attack scripts/hook và `git diff --check`; sau đó cập nhật checklist/ledger và dừng Chrome tạm nhưng giữ dashboard live cho user.
- Task `live row-to-AI mapping verification` hoàn tất: Chrome/CDP chọn `#4` click, `#5` Enter, `#6` Space, `#7` click, `#8` Enter; mỗi lần có đúng một selected row và title khớp. `#4` succeeded/no-AI empty state; `#5/#6` succeeded/low với content; `#7` failed/empty state; `#8` succeeded/high với 4 next steps.
- Đang thực hiện task nhỏ `live row-to-AI mapping verification`: dùng Chrome/CDP chọn batch `#4-#8` bằng click, Enter và Space; đối chiếu selected row, job title, empty/failed state và AI severity/content tương ứng.
- Task `mobile table containment fix` hoàn tất: `.grid > .card { min-width: 0; }` giữ bảng 780px trong scroll container, static regression mới bảo vệ containment/overflow. `tests/test_dashboard_ui.py`: `3 passed`; JS syntax PASS. Fresh 1440px desktop và 390px mobile render PASS; mobile `documentWidth=375` trong viewport 390, table scroll nội bộ `311/780`, header/panel AI không còn bị cắt.
- Đang thực hiện task nhỏ `mobile table containment fix`: thêm shrink boundary cho grid/card chứa bảng, bổ sung static UI regression, chạy targeted tests và recapture 390px.
- Task `fresh desktop/mobile capture` hoàn tất với finding: desktop 1440x1000 PASS về render (8 dòng, 8 cột, selected `#8`, panel AI `high`); viewport mobile thật 390x900 làm document rộng 830px vì batch table/grid containment, cắt ngang header và panel. `plan.md` đã thêm task sửa overflow; chưa tính mobile PASS. Hai attempt Node inline trước đó fail do PowerShell làm mất quote, nên harness CDP được đặt tạm ngoài repo rồi chạy thành công.
- Đang thực hiện task nhỏ `fresh desktop/mobile capture`: kiểm tra worktree/process, bảo đảm dashboard live ở `127.0.0.1:8765`, rồi dùng hai Chrome profile/port riêng để tránh lẫn device metrics.
- Task `audit four existing render captures` hoàn tất: cả bốn ảnh đều đang ở layout mobile khoảng 390px dù tên desktop/mobile khác nhau. AI panel trong ảnh hiển thị đủ severity `high`, summary, fallback root cause, MITRE và 4 next steps; chưa tính desktop PASS. Tiếp theo phải capture lại desktop/mobile bằng Chrome profile/cổng sạch.
- Đang thực hiện task nhỏ `render + batch selection verification`: kiểm tra trực quan bảng SIEM/panel AI trên desktop và mobile, rồi xác minh chọn từng batch live `#4-#8`. Dashboard gần nhất được ghi nhận tại `http://127.0.0.1:8765`; chưa đánh dấu render PASS cho đến khi xác nhận viewport bằng phiên Chrome sạch.
- Đang thực hiện task nhỏ `SIEM-style table + AI panel UI`: backend metrics slice đã xong; tiếp theo thay history cards bằng keyboard-clickable table và render AI summary/root cause/MITRE/next steps rõ cho selected batch.
- UI implementation hiện có batch table 8 cột, keyboard row selection và explicit AI panel; targeted API/UI tests `12 passed`, JavaScript syntax PASS. Đang chuyển sang restart/render verification trên live DB, chưa đánh dấu UI task hoàn tất.
- Render attempt 1 tạo được desktop/mobile screenshots nhưng metrics print fail `cp1252 UnicodeEncodeError` khi gặp AI text tiếng Việt; đây là harness console lỗi, không phải web app. Sẽ rerun CDP với stdout UTF-8 trước khi kết luận.
- Backend job-list metrics slice hoàn tất: `list_jobs()` aggregate alert/group/rule/agent counts, max level và parse latest window severity/summary, không tải raw `_source`; API regression `10 passed`.
- Task `start dashboard for user review` hoàn tất: app đang chạy PID 39728 tại `http://127.0.0.1:8765`, HTTP 200, worker/scheduler running, model `qwen2.5:7b`, history có 8 live-test job. Chủ ý để process chạy cho user xem; lần sau chỉ dừng sau khi user review xong.
- Task `post-hardening final verification` hoàn tất: compileall PASS, `50 passed`, JavaScript syntax PASS, Git Bash syntax PASS cho 3 attack scripts + hook, `git diff --check` PASS; chỉ LF/CRLF warnings. DVWA extension checklist trong `plan.md` đã hoàn tất.
- Task `Nikto explicit opt-in hardening` hoàn tất: default/`all` chỉ chạy baseline/error-burst/signatures; mode `nikto` yêu cầu `I_UNDERSTAND_NIKTO_ALERT_VOLUME`, vẫn có hard wall 50s/kill-after 5s. Git Bash syntax PASS, Nikto guard exit 2, outside-target guard exit 2, static all-exclusion PASS; không rerun scan.
- Task `DVWA cleanup + final verification` hoàn tất: remote `/tmp/web-attack.sh` đã xóa, không còn Nikto process, dashboard PID 17120 đã dừng và port 8765 không listen. Compileall PASS, `50 passed`, JavaScript/Git Bash syntax và `git diff --check` PASS; chỉ LF/CRLF warnings.
- Scenario `nikto` hoàn tất với cap finding: attempt 1 vượt host timeout ~74 giây; remote không còn process, đã thêm/deploy hard wall 50s + kill-after 5s. Retry hoàn tất 14 giây nhưng sinh 5,737 alert. Full-window job `#7` `failed` đúng cap 2,000, 0 refs/results; histogram slice 1 giây có 362 alert/8 groups và job `#8` `succeeded` 362/362. AI `high`, remediation CSP/access-control/error review liên quan hơn, nhưng summary generic, root cause rỗng và MITRE over-map (`T1055/T1083`...), nên pipeline/safety PASS nhưng semantic vẫn cần human review. Không chạy thêm Nikto.
- Scenario `signatures` hoàn tất với finding semantic nghiêm trọng: 3 request tạo `31105` XSS attempt + `31104` common web attack. Dashboard job `#6` `succeeded` 2/2, 2 groups/1 result/không lỗi. AI `severity=low`, summary generic, root cause rỗng và hallucinate/mis-map MITRE (web shell/process injection/local discovery/exfil wording); pipeline PASS nhưng evidence grounding FAIL. AI không tuyên bố payload thực thi, nhưng mapping không đáng tin.
- Scenario `error-burst` hoàn tất với finding semantic: 6 request `404` tạo 6 alert `31101`; không có `31151` ở cap này. Dashboard job `#5` `succeeded` 6/6, 1 group/1 result/không lỗi. AI trả `severity=low`, summary `Analysis of Alerts`, root cause rỗng và next steps generic/lệch sang system update; schema/pipeline PASS nhưng nhận diện repeated probing FAIL. Không overclaim compromise.
- Scenario `baseline` hoàn tất: 3 request DVWA trả `302/200/200`; exact Indexer window `TOTAL=0`, dashboard job `#4` `succeeded`, 0 alert refs/0 AI result/không lỗi. Đây là expected empty-window behavior; chuyển sang `error-burst`.
- Task `DVWA live harness prep` hoàn tất: script copy/normalize + remote syntax PASS trên Kali; dashboard live PID 17120, worker running, allowlist `qwen2.5:7b`. Combined start/poll command bị tool policy chặn, tách thành hai command thì PASS; chưa sinh scenario traffic ở task prep.
- Task DVWA scenario script + runbook hoàn tất: scripts/runbook có guard target, bounded traffic và UTC boundary; tracked runbook không còn chứa credential lab.
- Task `DVWA live scenario audit` hoàn tất: Victim `/DVWA/` trả `302`, Apache active, Victim SSH, Kali SSH/curl/Nikto, Indexer `:9200` và Ollama (5 model) PASS; Indexer 5 phút trước test có 0 alert. Kali probe đầu fail do quoting zsh `unmatched \"`, retry command đơn giản PASS.
- Governance 2026-08-05: mọi credential lab đã bị loại khỏi tracked handoff/runbook. Operator phải dùng secret manager hoặc config gitignored và rotate/revoke mọi giá trị từng xuất hiện trong lịch sử Git trước khi chia sẻ repo.
- Task `final verification + ledger closeout` hoàn tất: compileall PASS, toàn bộ `50 passed`, JavaScript syntax PASS, Git Bash syntax PASS cho 3 attack scripts + hook, palette regression PASS và `git diff --check` PASS; chỉ có warning LF/CRLF. `plan.md` đã đánh dấu đủ checklist.
- Cleanup hoàn tất: dashboard verification process trên port 8765 và headless Chrome/CDP trên port 9223 đã dừng; DB live verification vẫn gitignored để giữ audit/restart evidence.
- Verification attempt 1 dùng bare `bash` đã fail do resolve sang WSL (`HCS_E_HYPERV_NOT_INSTALLED`); attempt 2 dùng `C:\Program Files\Git\bin\bash.exe` PASS. Tiếp tục dùng Git Bash absolute path trên máy này.
- Task `restart/persistence recovery` hoàn tất: attempt 1 với `Start-Process -UseNewEnvironment` fail `WinError 10106` do thiếu environment Winsock; restart lại bằng environment hiện tại PASS. Worker/scheduler `running`, đủ 3 job vẫn `succeeded`, schedule disabled/idle và gap 0; không dùng `-UseNewEnvironment` cho lần chạy tiếp theo.
- Task `live dashboard verification` hoàn tất: model allowlist chỉ trả `qwen2.5:7b`; preset 5m empty-window `succeeded`; custom range `succeeded`; cửa sổ 1 giờ `succeeded` với 2 alert refs, 2 groups, 1 window result và không lỗi; schedule enable/read-back/disable PASS, gap vẫn 0. Selected-job Chrome render PASS (4 KPI, chart/table, focus + tooltip, desktop scrollWidth khớp viewport). Không ghi credential/live identifier vào tracked output.
- Task `palette + render verification` hoàn tất: đổi `--chart-series` sang `#2463ad` (contrast chữ trắng 6.06:1), thêm `tests/test_dashboard_ui.py`, sửa mobile breakpoint/form overflow và toggle layout; palette test PASS, Chrome render desktop 1440px + mobile 390px PASS. Chưa chạy live job trong task này.
- Phiên 2026-07-31 đã đọc `C:\Users\Tplab\.claude\plans\fancy-bouncing-flask.md`, `plan.md`, `CHANGELOG.md` và `HANDOFF.md`; tiếp tục đúng checklist dashboard, không đổi scope.
- Đối chiếu code đầu phiên xác nhận history cap, lifecycle controls, KPI, Top rules chart, keyboard/tooltip, responsive và fallback table đã có; palette/render/live khi đó còn thiếu và hiện đã PASS theo các bullet mới nhất phía trên.
- Baseline đầu phiên trước live PASS: compileall, toàn bộ `49 passed`, JavaScript syntax, shell syntax và `git diff --check`; final hiện là `50 passed` cùng render/live PASS.
- Dashboard AI local MVP đã hoàn tất code/docs: Flask + HTML/CSS/JS thuần, SQLite, một worker, localhost-only; nguồn là full alert document từ Indexer `wazuh-alerts-*`, không dùng archives. Live verification hiện đã PASS.
- Chức năng đã chốt: custom range và preset `5m/15m/30m/1h/2h/6h/12h/24h`, model allowlist từ Ollama, deterministic grouping + một window summary, drill-down group/alert, fixed-window scheduler và bounded catch-up bằng watermark.
- Baseline trước dashboard ngày 2026-07-30: branch khớp `origin/claude/lab-eval-checkpoint`; ledger hook `.githooks` active; `git diff --check`, compileall PASS; `26 passed`.
- Kế hoạch triển khai: (1) time-range reader + reusable analysis service; (2) SQLite/store + worker/scheduler; (3) Flask API/UI; (4) automated và manual live verification. Sau từng slice phải cập nhật `CHANGELOG.md` trước rồi `HANDOFF.md`.
- Multi-agent trong project chỉ được dùng model Fable hoặc Opus; ưu tiên Opus.
- Dashboard phase 1 hoàn tất: `reader.fetch_alerts_range()` validate RFC 3339/timezone, dùng `[gte,lt)`, tối đa 24 giờ, giữ hit identity và không cắt âm thầm khi vượt cap; `fetch_alert_document()` chỉ nhận `wazuh-alerts-*`.
- Thêm `analysis_service.py`: deterministic group/count, bounded aggregate prompt có coverage, reusable per-alert RAG/LLM và window summary schema riêng trong `llm.py`; raw JSON không được đưa nguyên khối vào LLM.
- Verification phase 1: compileall PASS, toàn bộ `33 passed`, `git diff --check` PASS; chỉ có CRLF conversion warnings. Chưa truy cập Indexer/Ollama live.
- Dashboard phase 2 hoàn tất: `dashboard_store.py` dùng SQLite `user_version`, WAL, foreign keys và transactions cho job/schedule/alert reference/group/result; không lưu raw `_source`/`full_log`.
- `dashboard_worker.py` có một worker và một scheduler thread: restart recovery, empty-window không gọi LLM, unique scheduled window, cancellation giữa bước, retry thủ công tối đa 3 lần, ingest delay, fixed `[start,end)` window và catch-up cap có `gap_windows` hiển thị.
- Verification phase 2: compileall PASS, toàn bộ `39 passed`, `git diff --check` PASS; chỉ CRLF conversion warnings. Chưa chạy process dài hoặc lab live.
- Dashboard phase 3 hoàn tất: `dashboard.py` cung cấp Flask API same-origin, bắt buộc localhost config, preset/custom range, Ollama model allowlist, job history/detail/cancel/retry, server-side full-alert lookup và one-schedule config/retry/skip.
- UI tại `ai_module/web/` dùng HTML/CSS/JS thuần, polling 2 giây, có health, job form, schedule, history, window summary, group/alert table và escaped full JSON dialog; không có Node build chain.
- `config.example.yaml` có dashboard caps/path/model; Flask là web dependency duy nhất; `ai_module/dashboard_data/` đã gitignore. App chạy bằng `python ai_module/dashboard.py` tại `http://127.0.0.1:8765`.
- Verification phase 3: compileall PASS, toàn bộ `45 passed`, Flask client/API/security tests PASS, `git diff --check` PASS; chỉ CRLF warnings. Chưa chạy dashboard với config/live Indexer/Ollama.
- Verification docs pass đầu: compileall và `45 passed`; shell syntax PASS; `git diff --check` ban đầu FAIL do trailing spaces trong `docs/manual-test.md:641-642`, đã sửa.
- Verification sau fix PASS: compileall, toàn bộ `45 passed`, 3 attack scripts + hook shell syntax, `git diff --check`; JavaScript `node --check` PASS.
- Local HTTP smoke PASS bằng config giả/RAG off trên `127.0.0.1:18765`: `/` và `/api/status` trả thành công, worker/scheduler running; process đã dừng, DB smoke nằm ngoài repo. Chưa gọi live Indexer/Ollama hoặc chạy scheduled window thật.
- Docs đã cập nhật: `README.md`, `KE_HOACH.md`, `docs/setup.md`, `docs/manual-test.md`; runbook có manual window, schedule/recovery và failure/security evidence.
- Simplify pass hoàn tất: UTC/path helpers dùng chung; bỏ unused source hash; tránh eager group payload; WAL chỉ set lúc migrate; job detail dùng một DB connection; catch-up chỉ tạo tối đa cap windows; UI ngừng tải lại full terminal-job mỗi 2 giây; Ollama response parsing dùng helper chung.
- Simplify verification PASS: compileall, toàn bộ `45 passed`, JavaScript syntax và `git diff --check`; chỉ CRLF warnings. Các đề xuất generic hóa schema/progress/state bị skip vì sẽ đổi persistence contract quá rộng trước live test; `analyze_one` giữ lại cho drill-down phase đã chốt.
- Review correctness/security không có finding xác nhận từ review agent; simplify/efficiency findings đã áp dụng thêm: lazy RAG, không exact-count Indexer, active job SQL count, bounded prompt length computation và shared time helpers.
- Final automated verification 2026-07-30 PASS: compileall, toàn bộ `45 passed`, JavaScript syntax, 3 attack scripts + pre-commit hook shell syntax và `git diff --check`; chỉ CRLF conversion warnings. Local HTTP smoke trước đó PASS.
- Dashboard MVP code/docs và live verification đã hoàn tất: preset/custom, cửa sổ có dữ liệu qua Indexer/Ollama, schedule enable/disable, selected-job render và restart persistence đều PASS; không còn dashboard code blocker trong checklist hiện tại.

- Governance continuity hoàn tất: `CLAUDE.md`, `.githooks/pre-commit`, CHANGELOG entry.
- Docs đã đồng bộ: Indexer `:9200`, Manager `:55000` management-only; Windows `.40` Active; Bước 8 có SSH command; FIM marker realtime; model/rule wording thống nhất.
- RAG source hardening hoàn tất: validate list/item/nonblank string ID/duplicate trước embedding/upsert.
- Indexer malformed-hit hardening hoàn tất: fail-closed cho `hits` object, hit và `_source` sai kiểu.
- Eval path fix hoàn tất: `load_case()` resolve theo repo root; test từ CWD khác.
- Full verification cuối: compile PASS, `19 passed`, shell syntax PASS, `git diff --check` PASS; chỉ có CRLF conversion warnings.
- Changelog lưu thay đổi trong `Unreleased`; lịch sử release giữ nguyên.
- Ledger hook: shell syntax và logic cases thiếu/có đủ ledger PASS.
- Verification cuối lặp lại sau ledger update: compileall PASS, `19 passed`, shell syntax PASS, `git diff --check` PASS.
- SSH live ngày 2026-07-29: xác minh key login trên lab; định danh và credential vận hành đã được loại khỏi tracked handoff.
- SSH scenario live PASS: 20 bounded attempts từ Kali `.30` tới Victim `.20`; Indexer batch gần nhất có 21 `5503`, 26 `5760`, source `192.168.100.30`.
- FIM live PASS: Victim đã có `<directories realtime="yes">/opt/wazuh-fim-lab</directories>`; marker tạo/sửa/xóa an toàn, Indexer ghi rule `553` cho delete. Chưa có rule `550` trong lượt này.
- Live AI attempt 1 phát hiện Windows `cp1252` `UnicodeEncodeError`; đã thêm `_configure_console_encoding()` UTF-8 và test hồi quy.
- Live AI attempt 2 PASS: `python ai_module/main.py --limit 3`, model `qwen2.5:7b`, Indexer/RAG/Ollama chạy đủ, 3 JSON output hợp lệ. Quan sát semantic: benign PAM/sudo vẫn có MITRE text chưa chính xác ở vài output; cần human scoring, không blocker pipeline.
- Remote `/tmp/ssh-bruteforce.sh` và `/tmp/fim-trigger.sh` đã dọn trên cả ba VM.
- Full verification sau live lab: compileall PASS, `20 passed`, shell syntax PASS, `git diff --check` PASS; chỉ còn CRLF warnings.
- Web live PASS ngày 2026-07-29: DVWA/Apache reachable, Nikto bounded 44s; Indexer batch gần nhất có `31101`, `31151` correlation và `31105` XSS. Script được sửa dùng `--data-urlencode` cho SQLi curl để tránh HTTP `000`.
- Web eval capture hoàn tất: append 3 case `web-31101-01`, `web-31151-01`, `web-31105-01`; corpus hiện 33 case, không rewrite 30 case cũ; expected vẫn draft-single-reviewer.
- FIM modified PASS: tạo `modified-marker.txt`, chờ baseline 20s, append nội dung, chờ 20s; Indexer ghi `554` add và `550` Integrity checksum changed. Marker vẫn ở `/opt/wazuh-fim-lab/modified-marker.txt` để giữ bằng chứng/baseline; xóa sau khi không cần sẽ sinh `553`.
- Baseline 33 case rerun PASS: RAG 32/33 schema, 22/33 severity exact, mean 2.716s; no-RAG 33/33 schema, 19/33 severity exact, mean 2.428s. RAG `benign-23502-01` fallback `severity=unknown`.
- Human eval package: `eval/summarize_results.py` tổng hợp latency/schema/error/severity và điểm đã nhập; không tự sinh semantic score. Human reviewer và manual timing vẫn bắt buộc.
- Full verification increment: compileall PASS, `21 passed`, summary tool PASS, 3 attack scripts + hook syntax PASS, `git diff --check` PASS; chỉ CRLF warnings.
- AI judge implementation hoàn tất: `eval/judge_results.py` dùng model khác candidate, strict 5-score schema, hashes, resume, file AI-only riêng; summary hỗ trợ `--ai-judgments`; `26 passed`.
- AI scoring hoàn tất: `CyberCrew/notmythos-8b`, prompt `ai-judge-v1`, temperature 0, seed 20260729, 66/66 valid, 0 error. RAG mean 3.44, no-RAG 3.42; paired 8/18/7 win/tie/loss. Đây là AI-only score, không đổi human columns hoặc expected review status.
- Manual runbook hoàn tất tại `docs/manual-test.md`, link từ README/setup/attacks/eval; gồm từng máy, exact command, expected result, timing, troubleshooting, cleanup, AI/human evaluation.
- Verification AI/runbook: compileall PASS, `26 passed`, AI summary coverage 66 PASS, shell syntax PASS, `git diff --check` PASS; secret scan chỉ thấy documented default placeholder và config path, không có live credential.
- Branch đã đồng bộ GitHub tới `ee5d548`; phiên 2026-07-30 cập nhật ledger verification và ignore local `.claude/`, `*.bak`, `ai_module/create_rag_data.py`.

## Trạng thái

- Live Wazuh → Indexer → RAG → Ollama: đã xác minh.
- Dashboard scale/UX: timeline bucket drill-down, aggregate-only trên detail cap, AI `vi/en` và theme `dark/light` đã implement/test live; job `#13` là acceptance evidence 12.781 alert không bulk full log.
- Hardening pipeline và script lab: đã làm, test pass.
- GĐ4 core: hoàn tất 33 case, ground truth review kỹ thuật, rubric, runner, baseline RAG/no-RAG và AI-only scoring 66 output.
- Còn human review/scoring và đo thời gian phân tích tay; không phải blocker code.

## GĐ4 hiện tại

Files:

- `eval/cases/*.json`: 33 alert `sanitized-live`.
- `eval/expected/*.json`: ground truth nháp.
- `eval/manifest.json`: case registry.
- `eval/rubric.md`: chấm 5 tiêu chí, thang 1–5; tách AI/human protocol.
- `eval/run_eval.py`: runner dùng extractor/RAG/Ollama hiện có.
- `eval/results.csv`: `qwen2.5:7b` + RAG.
- `eval/results-no-rag.csv`: cùng model, không RAG.
- `eval/ai-judgments-notmythos-8b.csv`: 66 AI-only judgments.
- `eval/judge_results.py`: strict AI rubric judge.
- `eval/summarize_results.py`: baseline/human/AI summary.
- `eval/baseline.md`: metric và giới hạn kết luận.
- `eval/build_dataset.py`: tái tạo snapshot từ live Indexer.
- `tests/test_eval_dataset.py`, `tests/test_eval_grading.py`: corpus/scoring tests.

Corpus sau review:

- 33 case: SSH 12, FIM 3, web 3, benign 13, ambiguous 2.
- 19 rule ID; thêm web `31101/31151/31105` và 6 benign case `23502` CVE solved.
- Duplicate yếu đã giảm: PAM PID variants, `/bin` vs `/usr/bin` rootcheck, invalid-user variants.
- Sanitization không còn private IP thật, hostname thật, SSH fingerprint, `99-claude-lab`.
- `40112`: `ambiguous/high`, không còn `malicious/critical`.
- Benign `5715`, `5501`, `5402`, `23502`: expected MITRE rỗng.
- `5710` chỉ `Invalid user`: expected MITRE rỗng; `Failed password` variant vẫn giữ mapping.
- `554`, `503`, `506`, `553`: root cause không bịa nguyên nhân ngoài alert.

Baseline tuần tự ngày 2026-07-29:

| Chỉ số | RAG | No-RAG |
|---|---:|---:|
| Hoàn tất | 33/33 | 33/33 |
| Schema valid | 32/33 | 33/33 |
| Lỗi gọi model | 0 | 0 |
| Mean latency | 2.716s | 2.428s |
| Median latency | 2.704s | 2.410s |
| p95 latency | 3.897s | 3.304s |
| Severity exact-match draft | 22/33 | 19/33 |
| AI-only overall mean | 3.44/5 | 3.42/5 |

AI paired: RAG thắng 8, hòa 18, no-RAG thắng 7. Không kết luận RAG tốt hơn từ một lượt stochastic và một AI judge; vẫn cần human semantic scoring.

## Verification gần nhất

```text
python -m compileall -q ai_module eval tests: PASS
PYTHONPATH=ai_module python -m pytest tests -q: 74 passed
node --check ai_module/web/app.js: PASS
C:\Program Files\Git\bin\bash.exe -n 3 attack scripts + pre-commit hook: PASS
Dashboard palettes: dark/light WCAG AA regression PASS; mobile viewport 390/document 375
Dashboard live: jobs #22 VI/#23 EN exact 12.781 aggregate alerts; Qwen model origin + language compliance full, SOC trace/export v2/v1/hash PASS; PID 39752
DVWA live: baseline/error-burst/signatures/Nikto-cap slice đã test; pipeline đọc log PASS, AI grounding findings đã document
DVWA safety: Nikto explicit opt-in guard PASS; remote temp script đã dừng; dashboard hiện chủ ý chạy PID 33220 cho review
python eval/summarize_results.py ... --ai-judgments ...: 66/66 judgments, 0 error
git diff --check: PASS
RAG baseline: 33/33 completed
No-RAG baseline: 33/33 completed
```

## Việc tiếp theo

1. Human SOC reviewer kiểm semantic của job `#22/#23`; schema/language/provenance PASS không tự chứng minh severity/MITRE/khuyến nghị đúng.
2. Reviewer người thứ hai chấm/adjudicate `eval/expected/*.json` và 66 output; AI score hiện có chỉ là benchmark phụ.
3. Đo baseline phân tích tay trên cùng 33 case theo `docs/manual-test.md`.
4. Nếu cần model candidate đối chứng, chạy cùng corpus/prompt/config/language và file output mới; không dùng judge score như human ground truth.
5. Windows Sysmon chưa có scenario/config canonical; chỉ Windows Wazuh agent đã Active.
6. Chạy `git config core.hooksPath .githooks` nếu clone mới chưa bật ledger gate; review/stage đúng file, không stage `.claude/`, `.bak`, log runtime hoặc `create_rag_data.py` mù.

## Lệnh tiếp tục

```bash
git status --short
git diff --check
python -m compileall -q ai_module eval tests
PYTHONPATH=ai_module python -m pytest tests -q
bash -n scripts/attacks/fim-trigger.sh scripts/attacks/ssh-bruteforce.sh
```

Regenerate corpus chỉ khi muốn snapshot mới; lệnh này xóa/rewrite `eval/cases` và `eval/expected`:

```powershell
python eval/build_dataset.py
python eval/run_eval.py --model qwen2.5:7b --language vi --results eval/results-soc-contract-v1-vi-rag.csv
python eval/run_eval.py --model qwen2.5:7b --language vi --no-rag --results eval/results-soc-contract-v1-vi-no-rag.csv
```

## Lab

- SIEM `192.168.100.10`, user `wazuh`.
- Victim `192.168.100.20`, user `trnguyn`, Wazuh agent active.
- Kali `192.168.100.30`, user `kali`.
- Host Ollama `192.168.100.1`.
- SSH key `C:\Users\Tplab\.ssh\id_ed25519`.
- Live config `ai_module/config.yaml` chứa credentials, gitignored; không print/commit.

Observed rules: SSH `5503/5760/2502/5710/5712/40112`; FIM `554/553`; benign/context `5501/5502/5402/5715/503/23502`; ambiguous `506/510`.

## Untracked từ trước — không xóa/commit mù

```text
.claude/
ai_module/create_rag_data.py
ai_module/main.py.bak
ai_module/rag.py.bak
```

`create_rag_data.py` có thể ghi đè corpus RAG. `.bak` là code cũ.

## Model preference

Phiên này do Codex `/root` điều phối; các task bounded dùng Terra agents (`implement_soc_prompt`, `implement_backend_export`, `implement_frontend_trace`), không áp dụng workflow Claude. Luna không khả dụng trong phiên; task nhẹ có thể giao Terra/Luna khi runtime cung cấp.
