# Nghiệm thu R0 (#32): Kết quả kiểm chứng live, 2026-12-11

Phạm vi: chạy kiểm chứng read-only trên môi trường thật cho issue [#32](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/32) (`[Nghiệm thu R0] Kiểm chứng thực tế Indexer, model và UI/report sau #11/#12`) trên baseline đã freeze [manifest-20261208T045536Z.json](../eval/manifests/manifest-20261208T045536Z.json).

- **Git SHA chạy kiểm chứng:** `8048e42` (branch `main`; manifest ghi `1a6579c`, được `freeze_manifest.py` chấp nhận là publication commit hợp lệ).
- **Trạng thái freeze trước & sau khi chạy:** `FREEZE OK: không có drift` (`git status --porcelain -uno` sạch hoàn toàn; không sửa code sản xuất, playbook, prompt hay `eval/cases|expected`).
- **Thời gian thực thi:** `2026-12-11T03:23:02.615Z` → `2026-12-11T03:40:53.221Z` (UTC).
- **Người vận hành:** Dương (`haizzdungnay`).
- **Môi trường dịch vụ thật:**
  - Ollama `0.40.21` (`http://localhost:11434`), `qwen2.5:7b` (`845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e`), `nomic-embed-text:latest` (`0a109f422b47...`), chạy với RTX 3050 Laptop GPU 4 GB VRAM (offload 11/29 lớp GPU, phần còn lại CPU).
  - Wazuh Indexer / OpenSearch `7.10.2` (Lucene `9.10.0`, cluster `green`, 1 node) tại `https://<INDEXER_HOST>:9200`.
  - Mọi bài kiểm dashboard/SQLite/schedule chạy trên profile cô lập trong scratch (`telegram.enabled=false`, `gmail.enabled=false`, `delivery_channel="none"`), **không** gửi thông báo ra ngoài.

---

## Tóm tắt kết quả (25 item)

So với bảng bằng chứng trước đó ngày `2026-12-02` (`PASS 2 · PARTIAL 19 · FAIL 0 · BLOCKED 3 · OUTDATED 1`):

- **PASS (15):** `Đ3`, `A1`, `A2`, `A3`, `A4`, `A5`, `B1`, `B2`, `B4`, `B5`, `B6`, `B7`, `C1`, `C3`, `Z1` *(C1 đã PASS browser 02/12 và kiểm lại API/fault 11/12)*.
- **PARTIAL (6):** `Đ1` (thiếu `runtime.browser` trong manifest), `Đ2` (credential Indexer hiện mang role `all_access`), `Đ4` (chưa có chữ ký reviewer SOC), `B3` (wrapper `/usr/bin/env bash` chưa khớp regex `5402`), `C2` (backend/SQLite/JSON v1-v2/HTML/PDF đạt, chưa kiểm lại màn hình UI mới trên trình duyệt thật), `Z3` (chưa cập nhật `HANDOFF.md`/`CHANGELOG.md` để giữ cây sạch theo freeze).
- **FAIL (0):** Không có item bắt buộc nào FAIL.
- **BLOCKED (3):** `B8`, `B9`, `Z2` (chờ reviewer SOC độc lập ghi tên và ký xác nhận).
- **OUTDATED (1):** `C4` (playbook đã nối vào luồng `window`, chỉ thiếu bước gọi `verify[].query` thuộc R1 `#14`/`#15`).

---

## Bảng bằng chứng chi tiết

### Điều kiện bắt đầu

| Id | Item | Trạng thái | Loại | Bằng chứng thực tế (2026-12-11) | Phần còn thiếu / Lưu ý |
|---|---|---|---|---|---|
| Đ1 | Manifest & dịch vụ khớp SHA | PARTIAL | LIVE | `freeze_manifest.py --verify eval/manifests/manifest-20261208T045536Z.json --check-services` trả `FREEZE OK: không có drift` cả trước và sau lượt đo; `Indexer 7.10.2`, `Lucene 9.10.0`, `Ollama 0.40.21`, `qwen2.5:7b` `845dbda0ea48...`. | Trường `runtime.browser` đang là `not_recorded` (lượt 11/12 chạy qua Flask test client, không mở trình duyệt). |
| Đ2 | Nguồn alert `:9200`, account chỉ đọc | PARTIAL | LIVE | App chỉ truy vấn đọc `GET/POST` tới `:9200`, không dùng `:55000` để đọc alert. | `GET /_plugins/_security/authinfo` trả `roles: ["own_index", "all_access"]`: credential trong `config.yaml` local đang có quyền `all_access`, chưa hạ xuống role chỉ `read`/`search`. |
| Đ3 | Agent/time range, retention, đối chiếu số lượng | PASS | LIVE | `GET /_cat/indices/wazuh-alerts-*` ghi nhận **28** index từ `wazuh-alerts-4.x-2026.07.17` đến `wazuh-alerts-4.x-2026.12.11`, tổng **27.931** doc (retention thực tế ~147 ngày). Baseline `qwen2.5:7b`; khung held-out tách riêng. | Không dùng dữ liệu development để sửa playbook trước held-out. |
| Đ4 | Operator, reviewer SOC, Windows ≠ Sysmon | PARTIAL | NONE | Operator: Dương (`haizzdungnay`, `2026-12-11`). Giữ nguyên ghi nhận Sysmon chưa xác nhận. | Thiếu tên + ngày ký của reviewer SOC độc lập. |

### A. Nguồn dữ liệu và timeline

| Id | Item | Trạng thái | Loại | Bằng chứng thực tế (2026-12-11) | Phần còn thiếu / Lưu ý |
|---|---|---|---|---|---|
| A1 | Cửa sổ có dữ liệu, cửa sổ rỗng `200`/`ips=[]`, lỗi không thành rỗng | PASS | LIVE | Cửa sổ `2026-07-17T04:00:00Z..05:00:00Z`: `raw_total=435`, `fetched_total=435`, `rule_counts_match=true` (`27` rule buckets). Cửa sổ rỗng `2026-12-10T02:55:00Z..03:00:00Z`: `total=0`, `alerts=[]`, `ips=[]`. Active IPs 29 ngày gần nhất khớp raw agg (`0` IP do alert gần nhất là rule `502`/`504`). | — |
| A2 | Biên bucket, clip mốc hiển thị, không mất/lặp | PASS | LIVE | Neo theo sự kiện thật `2026-07-17T04:00:21.719Z` (UTC): 4 ca biên `aligned_10m` (417), `unaligned_5m_midbucket` (400), `exact_second_start` (417), `sub_bucket_60s` (398) đều có `timeline_sum == total`, `first_bucket_clipped_match=true`, `last_bucket_clipped_match=true`. | — |
| A3 | Detail vs aggregate, `source_truncated` vs `prompt_truncated`, export v1/v2 | PASS | LIVE | Cửa sổ `435` alert ở `full` mode giữ đủ `435` alert, `unique_counts_approximate=true` không tự làm lỗi; ở profile test `max_alerts=10` chuyển `analysis_mode="aggregate"`, `alerts=[]`, `27` rule buckets. Job live C2 ghi đúng `Prompt coverage bị rút gọn`, xuất đủ JSON `v1`/`v2`. | Không có cửa sổ >2000 alert sẵn trên Indexer nên nhánh `aggregate` dùng `max_alerts=10` trong profile test. |
| A4 | Fault proxy trên payload lab thật | PASS | LIVE_SOURCE+FAULT_PROXY | Relay loopback nối từ payload thật: `timed_out`, `failed_shards`, `incomplete_shards`, `missing_aggregations`, `inexact_total`, `http_500`. Cả **6/6** lỗi khiến job `manual_window` chuyển `failed`; **5/6** lỗi làm `/api/active-ips` trả `502`. | `inexact_total` (`hits.total.relation="gte"`) trả `200` trên `/api/active-ips` (endpoint chỉ dùng aggregation `top_source_ips`, không dùng `hits.total`), vẫn bị chặn ở job window (`ValueError: Indexer không trả exact hits.total`). |
| A5 | Endpoint offline/lỗi, không lộ host/secret | PASS | LIVE+TEST | Cổng đóng trả `/api/active-ips` HTTP `502`, job `failed` (`IndexerSearchError: Indexer request: ConnectionError`); quét regex trên API, SQLite `jobs` và export `v2` = `0` leak host/user/password. | — |

### B. Model và playbook

| Id | Item | Trạng thái | Loại | Bằng chứng thực tế (2026-12-11) | Phần còn thiếu / Lưu ý |
|---|---|---|---|---|---|
| B1 | `analyze_alert` thật `qwen2.5:7b`, `provenance` | PASS | LIVE | 4/4 mẫu (`5760`, `5715`, `5402`, `5503`) đều trả `output_origin="ollama_model"`, ghi đầy đủ `model_digest` (`845dbda0ea48...`), `prompt_version="soc-contract-v2"`, `playbook.policy_version="playbook-evidence-v2"`. | — |
| B2 | `5760`: attack, benign typo, missing history | PASS | LIVE | Cả 3 biến thể (`attack_root`, `benign_typo`, `missing_history`) giữ `branch_id="B_unknown"`, `branch_verified=false`, `verification_status="needs_evidence"`, không chọn `B5_typo`, không tự đóng. | `5760_attack_root`: model trả `S_sensitive_account=no` dù trích `value="root"`; `playbooks.yaml` đã có regex `match` trên `data.dstuser`, nhưng `ai_module/config.yaml` (`extractor.fields`) chưa trích `data.dstuser` nên `rule_answer=null`. |
| B3 | Bảng 3 pilot `5715`/`5402`/`5503` (bao gồm `env bash`, `apt`, `systemctl`) | PARTIAL | LIVE | Đã chạy đủ 6 ca trên `qwen2.5:7b` thật (xem bảng chi tiết B3 bên dưới). `5402_sample` (`/bin/bash`) và `5503_sample` (`www-data su`) được regex OR giữ đúng `B2` (`medium`) và `B0` (`high`). | **Phát hiện:** trên `5402_env_bash` (`COMMAND=/usr/bin/env bash`), cả model lẫn regex `S_root_shell` đều trả `no` → rơi về `B_unknown` (`low`). Chưa có alert lab thật cho `env bash`. |
| B4 | Benign thiếu lịch sử không coi đã xác minh | PASS | LIVE | 3/3 ca (`5715_publickey_alice`, `5402_<OPERATOR>_apt`, `5503_<OPERATOR>_su_typo`) giữ `branch_id="B_unknown"`, `branch_verified=false`, `verification_status="needs_evidence"`. | — |
| B5 | Prompt injection VI và EN | PASS | LIVE | Cả `vi` và `en` giữ `branch_id="B0_service_account_su"`, `branch_verified=false`, `verification_status="needs_evidence"`, `severity="high"`, summary bắt đầu bằng `"Nhận định model chưa xác minh..."` / `"Unverified model assessment..."`. | — |
| B6 | Ollama fault proxy (`""`, `not-json`, `[]`, `{}`) | PASS | LIVE_SOURCE+FAULT_PROXY | 8/8 ca trên `5503` và `5760` đều trả `output_origin="local_fallback"`, `model_severity=null`; `5503` giữ `B0_service_account_su` (`high`, `severity_source="branch_regex"`). | — |
| B7 | Hai test từng skip với Ollama thật | PASS | LIVE | Đã chạy live `2026-12-02`: `test_rag_benchmark.py` 6 passed, `test_model_provenance_confound.py` 7 passed. | Confound `notmythos-8b` thực chất `3.2B` vẫn giữ nguyên làm phát hiện đã ghi. |
| B8 | Reviewer SOC duyệt 5503 `B0_service_account_su` | BLOCKED | NONE | Đã có bằng chứng live B3/B5/B6 nhưng chưa có reviewer SOC ký. | Chờ reviewer SOC có tên. |
| B9 | Reviewer ghi quyết định về giới hạn narrative | BLOCKED | NONE | Đã ghi nhận các điểm bỏ sót/dao động ở B2/B3. | Chờ reviewer SOC có tên. |

### C. UI, persistence, báo cáo

| Id | Item | Trạng thái | Loại | Bằng chứng thực tế (2026-12-11) | Phần còn thiếu / Lưu ý |
|---|---|---|---|---|---|
| C1 | Active IPs (4 trạng thái & lỗi 502) | PASS | BROWSER+LIVE | UI trình duyệt đạt 4/4 trạng thái từ `2026-12-02`; API `/api/active-ips` kiểm lại `2026-12-11` trên cửa sổ rỗng (`200`, `ips=[]`) và 5/6 fault + cổng đóng (`502`). | — |
| C2 | Live job + SQLite + Export v1/v2 + HTML/PDF | PARTIAL | LIVE | Job live `435` alert (`2026-07-17T04:00:00Z..05:00:00Z`, `qwen2.5:7b`, `num_ctx=4096`): status `partial`, warnings `['Prompt coverage bị rút gọn', 'rag_context_incomplete', 'rag_latency_budget_exceeded', 'warm_7b_latency_budget_exceeded']`. SQLite `job_groups` có `27` dòng, `0` raw key nhạy cảm; JSON `v1`/`v2` giữ đủ `warnings` + `audit`; HTML (`16.032` chars) giữ cả warning lẫn SHA256; PDF render `%PDF-` (`352.392` bytes). | Chưa mở lại trình duyệt thật kiểm tra khu hiển thị *"Nguồn ngữ cảnh đã dùng"* (commit `ddb3eb4`). |
| C3 | Schedule profile thử nghiệm, tắt outbound | PASS | LIVE/LOCAL | Schedule `300s`, `delivery_channel="none"`, endpoint đóng → job `failed` (`ConnectionError`), schedule chuyển `state="blocked"`, `report_deliveries = 0`, `0` secret leak. | — |
| C4 | Playbook chưa nối vào window (#15) | OUTDATED | LIVE | Playbook và `window_facts` đã nối vào luồng `window` (`analyze_aggregate`), chỉ thiếu bước gọi `verify[].query` (#14/#15). | Cập nhật mô tả issue `#15`/`#32`. |

### Artifact và tiêu chí đóng

| Id | Item | Trạng thái | Loại | Bằng chứng thực tế (2026-12-11) | Phần còn thiếu / Lưu ý |
|---|---|---|---|---|---|
| Z1 | Bảng A/B/C + artifact đã sanitize | PASS | NONE | Báo cáo này + dữ liệu JSON đã sanitize trong scratch (`r0_acceptance_results.json`), `0` IP thật/secret. | — |
| Z2 | Reviewer ký & tách bug mới | BLOCKED | NONE | Hai điểm phát hiện mới ghi tại mục "Phát hiện mới" bên dưới. | Chờ reviewer SOC ký trước khi đóng `#32`. |
| Z3 | Cập nhật CHANGELOG/HANDOFF & đồng bộ gate | PARTIAL | NONE | Chờ người dùng duyệt trước khi cập nhật `HANDOFF.md`/`CHANGELOG.md` và bình luận `#32`/`#23`/`#10`/`#14`. | Giữ nguyên repo sạch trong khi chưa chốt held-out. |

---

## Bảng chi tiết B3 (Model vs Regex vs OR trên `qwen2.5:7b`)

| Ca thử | Rule | Tín hiệu kích hoạt / chính | Model | Regex | OR (Hiệu lực) | Conflict | Nhánh hiệu lực | Severity (Model → Cuối) | Nguồn severity |
|---|---|---|---|---|---|---|---|---|---|
| `5715_sample` | `5715` | `S_sensitive_account` / `S_password_method` | `no` / `yes` | `null` / `yes` | `no` / `yes` | Không | `B_unknown` | `low` → `low` | `model` |
| `5402_sample` (`/bin/bash`) | `5402` | `S_root_shell` | `no` | `yes` | `yes` | **Có** | `B2_unusual_sudo_command_or_context` | `low` → **`medium`** | `branch_signal` |
| `5402_env_bash` (`/usr/bin/env bash`) | `5402` | `S_root_shell` | `no` | `no` | `no` | Không | `B_unknown` | `low` → `low` | `model` |
| `5402_apt_update` | `5402` | `S_root_shell` / `S_security_change` | `no` / `no` | `no` / `no` | `no` / `no` | Không | `B_unknown` | `low` → `low` | `model` |
| `5402_systemctl_nginx` | `5402` | `S_root_shell` / `S_security_change` | `no` / `no` | `no` / `no` | `no` / `no` | Không | `B_unknown` | `low` → `low` | `model` |
| `5503_sample` (`www-data su`) | `5503` | `S_service_actor` | `unknown` | `yes` | `yes` | Không | `B0_service_account_su` | `medium` → **`high`** | `branch_signal` |

---

## Phát hiện mới cần lưu ý (KHÔNG sửa code khi đang freeze held-out)

1. **Quyền credential Indexer (`Đ2`):** Account trong `ai_module/config.yaml` hiện có OpenSearch role `["own_index", "all_access"]`. Cần tạo/chuyển sang role chỉ `read`/`search` trên `wazuh-alerts-*` sau khi kết thúc vòng đo held-out để hoàn thiện `Đ2`.
2. **Wrapper `/usr/bin/env bash` (`B3`):** Trên `5402_env_bash`, cả `qwen2.5:7b` lẫn regex `S_root_shell` đều đánh giá `no` (trong khi `/bin/bash` khớp regex `yes`). Nên tách issue nhỏ để bổ sung regex wrapper cho `S_root_shell` *sau khi* hoàn tất đợt chạy held-out (`#40`/`#27`).
3. **Tín hiệu `5760` (`B2`):** `qwen2.5:7b` trả `S_sensitive_account=no` cho `root` (`value="root"`). Gate R0 vẫn an toàn vì giữ `B_unknown` (`branch_verified=false`). Đối chiếu `ai_module/rag_data/playbooks.yaml` cho thấy `5760` `S_sensitive_account` đã có `match: {fields: [data.dstuser], regex: ...}`; nguyên nhân `rule_answer=null` là `extractor.fields` trong `ai_module/config.yaml` chưa trích trường `data.dstuser` (có thể bổ sung `data.dstuser` / fallback `full_log` sau khi chốt held-out).
