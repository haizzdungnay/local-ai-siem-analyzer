# Kế hoạch & tiến độ kiểm thử tay toàn bộ tính năng (sau `#47`–`#52`)

- **Người thực hiện:** Nguyên (`Trnguyn`), thao tác tay trên lab của Nguyên. Kết quả được dùng làm bằng chứng **do người thao tác**, bổ sung cho các lượt AI operator ngày `2026-12-14`.
- **Mốc code:** `main` từ `fa69fd1` trở đi (đã có `#47`–`#52`). Ghi SHA thật vào từng ca khi chạy.
- **Issue theo dõi:** #54. Mỗi nhóm ca có issue riêng (bảng Mục 1).
- **Tài liệu bước chi tiết** (file này chỉ ghi ca, kỳ vọng và tiến độ): [`manual-test.md`](manual-test.md) (lab, AI, dashboard), [`release-runbook-mvp.md`](release-runbook-mvp.md) Mục 2–5 (duyệt và thực thi), [`r4-wazuh-block-ip-runbook.md`](r4-wazuh-block-ip-runbook.md), [`telegram.md`](telegram.md), [`gmail.md`](gmail.md), [`../Start.md`](../Start.md), [`DATN OPS.md`](DATN%20OPS.md).

---

## 0. Quy tắc chung

**An toàn**
- Chỉ tấn công/khóa IP trong lab: victim Linux `agent_id="001"` và nguồn thử nghiệm Kali. Không nhắm máy thật, không chặn IP quản trị, Manager, gateway hay DNS.
- Không chạm `tag: bcbv-20261208`. Không chạy `eval/build_dataset.py`.
- Không sửa `playbooks.yaml`, prompt hay ngưỡng trong lúc chạy một đợt test. Nếu phải sửa code, mở issue lỗi và chạy lại các ca bị ảnh hưởng sau khi sửa.

**Bảo mật dữ liệu**
- Token Telegram, App Password Gmail, mật khẩu operator, credential Indexer/Manager chỉ để ở file local đã ignore (`ai_module/config.yaml`, `ai_module/*.local.env`). Không dán vào issue, chat, ảnh chụp hay file track.
- Trong issue và trong file này dùng placeholder: `<SIEM_IP>`, `<VICTIM_IP>`, `<KALI_IP>`, `<ADMIN_IP>`, `<VICTIM_HOST>`, `<LAB_USER>`, hoặc IP RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
- Ảnh chụp phải che hostname, IP lab, username thật, email, chat ID trước khi đính kèm.
- Bằng chứng thô (log, DB, ảnh gốc) để ở thư mục scratch **ngoài repo**. Issue chỉ nhận bản đã che.

**Ký hiệu trạng thái**

| Ký hiệu | Nghĩa |
|---|---|
| ⬜ | Chưa chạy |
| 🔄 | Đang chạy / chạy dở |
| ✅ | PASS — đúng toàn bộ kỳ vọng |
| ❌ | FAIL — có issue lỗi kèm số |
| ⚠️ | Blocked — không chạy được vì điều kiện ngoài (ghi lý do) |
| ➖ | N/A — không áp dụng cho cấu hình này (ghi lý do) |

**Ưu tiên:** `P0` phải PASS trước khi kết thúc dự án; `P1` nên chạy; `P2` chạy nếu còn thời gian.

**Cách ghi kết quả:** sửa trực tiếp cột Trạng thái, Ngày (`YYYY-MM-DD`), Bằng chứng/Issue của ca trong file này. Mỗi ngày test thêm một dòng vào Mục 6. Mỗi ca FAIL phải có issue lỗi theo mẫu Mục 4.

---

## 1. Lộ trình và tiến độ tổng

Ngày là đề xuất. Nếu lịch bảo vệ thay đổi thì dời cả đợt, không cắt ca `P0`.

| Đợt | Nhóm ca | Issue | Ngày dự kiến | Số ca (P0) | ✅ | ❌ | ⚠️ | Trạng thái |
|---|---|---|---|---|---|---|---|---|
| 0 | Chuẩn bị môi trường (`PRE`) | #54 | 2026-12-15 | 8 (8) | 8 | 0 | 0 | ✅ |
| 1 | Thông báo Telegram (`TG`) | #55 | 2026-12-15 | 14 (9) | 14 | 0 | 0 | ✅ |
| 1 | Thông báo Gmail (`GM`) | #56 | 2026-12-16 | 12 (9) | 11 | 0 | 1 | ✅ |
| 2 | Agent vận hành — điều tra + luồng chính (`INV`, `RUN`) | #57 | 2026-12-16 → 17 | 16 (11) | 16 | 0 | 0 | ✅ |
| 2 | Agent vận hành — ca lỗi, khẩn cấp, grant/MCP (`FLT`, `OPS`) | #58 | 2026-12-17 → 18 | 22 (11) | 22 | 0 | 0 | ✅ |
| 3 | Phân tích cửa sổ (`WIN`) | #59 | 2026-12-18 | 14 (6) | 0 | 0 | 0 | ⬜ |
| 3 | Dashboard: lịch, IP, review, export (`DSH`) | #59 | 2026-12-18 → 19 | 13 (5) | 0 | 0 | 0 | ⬜ |
| 4 | Security Tests & sinh alert lab (`SEC`) | #60 | 2026-12-19 | 8 (4) | 0 | 0 | 0 | ⬜ |
| 5 | Runtime, auth/RBAC, bảo mật, bảo trì (`RT`) | #61 | 2026-12-19 → 20 | 16 (9) | 0 | 0 | 0 | ⬜ |
| 6 | Tổng kết, cập nhật CHANGELOG/HANDOFF, đóng issue | #54 | 2026-12-21 | — | — | — | — | ⬜ |
| | **Tổng** | | | **123 (72)** | **71** | **0** | **1** | |

Việc không phải test nhưng cùng đợt: sửa `scripts/freeze_manifest.py` (#62, làm trước `RT-15`), chốt tài liệu bảo vệ và cấu hình cục bộ (#63).

---

## 2. Đợt 0 — Chuẩn bị môi trường (`PRE`)

Ghi bảng phiên bản này một lần cho cả đợt, rồi chép vào mọi issue lỗi.

| Thành phần | Giá trị đã ghi |
|---|---|
| Commit `main` (SHA) | `62fa90b` (`origin/main`, 2026-12-15) |
| Python / OS host | |
| Ollama version, `qwen2.5:7b` digest, `nomic-embed-text` digest | version: chưa ghi; `qwen2.5:7b` `845dbda0ea48`, `nomic-embed-text` `0a109f422b47` (khớp manifest freeze BCBV) |
| Wazuh (Manager/Indexer) version | |
| GPU / VRAM (ảnh hưởng `num_ctx` hiệu lực) | NVIDIA RTX 5070 Ti 16 GB (theo Bảng 1.5 báo cáo; chưa đối chiếu `nvidia-smi` đợt này) |
| Trình duyệt | |
| Profile config (đường dẫn scratch, không ghi nội dung secret) | `C:\Users\<LAB_USER>\siem-test-20261215\config.yaml` + `dashboard-test.db`, cổng `8766` |

| Mã ca | Việc | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|
| PRE-01 | `git pull` trên `main`, `git status` sạch | HEAD ≥ `fa69fd1`, không file track bị sửa | P0 | ✅ | 2026-12-15 | HEAD `62fa90b` = `origin/main`; `git status`: không file track bị sửa (sửa cục bộ `HANDOFF.md` đã chuyển vào branch `#62`, `git restore` trên máy). Còn file chưa track của #63 (không thuộc tiêu chí) |
| PRE-02 | `python -m pytest tests -q -p no:cacheprovider` | Toàn bộ PASS (mốc `fa69fd1`: `1177 passed, 2 skipped`) | P0 | ✅ | 2026-12-15 | `1177 passed, 2 skipped in 133.95s` trên máy điều khiển |
| PRE-03 | `python scripts/lab_preflight_check.py --json --timeout 5` | Ollama, Indexer, Manager PASS; agent `001` Active | P0 | ✅ | 2026-12-15 | #64 đã sửa. **Retest 19:26** trên `d58c977`: `overall_status: PASS`; Ollama PASS (`missing_recommended: []`), Indexer PASS (green, 1 node), Manager PASS (JWT), agents PASS — Ubuntu victim `active`, Windows victim `disconnected` (Sysmon chưa xác nhận; ảnh hưởng nhóm cần Windows). Lần chạy đầu (`62fa90b`) ❌: #64. `overall_status=WARN`: Indexer PASS (green, 1 node), Manager PASS, agent Ubuntu `active`; **Ollama WARN** vì script còn đòi `qwen2.5:3b` (nhóm chỉ dùng `qwen2.5:7b`). Agent Windows `.40` `disconnected` (ngoài tiêu chí) |
| PRE-04 | Đo lệch giờ host / victim / Kali / Manager (`#53`) | Lệch ≤ 1 s; nếu lớn hơn thì đồng bộ hoặc ghi độ lệch để quy đổi cửa sổ | P0 | ✅ | 2026-12-15 | So với NTP (`timedatectl timesync-status`): victim `-3.378ms`, SIEM/Manager `+4.574ms`, Kali `+5.268ms`. Máy điều khiển: `w32tm /stripchart` lỗi `0x800705B4` (không nhận phản hồi NTP), nguồn `Local CMOS Clock`; đo qua SSH với victim: trước chỉnh `victim-host=-1027ms` (RTT 440) → `Set-Date -Adjust -800ms` → sau chỉnh `-229ms` (RTT 303), tức lệch trong khoảng `-229…+74ms`. Đồng hồ máy điều khiển trôi ~1 s/ngày: đo lại trước mỗi lượt live (#63) |
| PRE-05 | `ollama list` | Có `qwen2.5:7b`, `nomic-embed-text` | P0 | ✅ | 2026-12-15 | `qwen2.5:7b` `845dbda0ea48`, `nomic-embed-text:latest` `0a109f422b47` |
| PRE-06 | Tạo config scratch cho đợt test (copy `config.yaml`, DB riêng ngoài repo) | Dashboard test không ghi vào DB thật; `config.yaml` gốc không đổi | P0 | ✅ | 2026-12-15 | Config scratch ngoài repo (`dashboard.database_path` riêng, `port: 8766`, `operator_auth.enabled: true`, `security_tests.enabled: true`), chạy `dashboard.create_app(<scratch config>)` vì `Star.py` luôn đọc config gốc. `127.0.0.1:8766` LISTENING, `/api/runtime/health` → `401` (đã bật đăng nhập); DB scratch tạo lúc 14:06:15; DB thật `LastWriteTime` 2026-12-12 16:44:32 (không đổi). SHA-256 config gốc đầu đợt: `3444AB2419CC…` (so lại cuối đợt) |
| PRE-07 | Tạo 5 operator test (`viewer`, `analyst`, `reviewer`, `approver`, `admin`) và một `approver-2` | Mật khẩu chỉ ở file local ignore; hash qua biến môi trường | P0 | ✅ | 2026-12-15 | 6 tài khoản `t-viewer`/`t-analyst`/`t-reviewer`/`t-approver`/`t-admin`/`t-approver2` tạo trong DB scratch bằng script ngoài repo (`OperatorAuthService.bootstrap_operator`, mật khẩu nhập `getpass`, DB chỉ lưu hash `scrypt`, `created=True` ×6); mật khẩu sinh ngẫu nhiên 16 ký tự, chỉ ở file trong thư mục scratch. **Lệch tiêu chí:** config chỉ nạp được 1 operator qua biến môi trường (`bootstrap_operator.password_hash_env`) nên không dùng biến môi trường cho 6 tài khoản. Đăng nhập thử `t-viewer` trên `/approvals`: "Đăng nhập thành công", role `viewer (v1)`, permissions `read` |
| PRE-08 | Victim: AR script đã cài và `sha256` khớp, `protected_ips.conf` có IP quản trị/Manager/gateway/DNS, `iptables -S INPUT` sạch rule `wazuh-ai-rem:` | Khớp `release-runbook-mvp.md` Mục 3 | P0 | ✅ | 2026-12-15 | `sha256` `9efe0c8cdbf6…bb13559` khớp runbook; `protected_ips.conf` có đủ `<SIEM_IP>` (Manager/Indexer), `<ADMIN_IP>` (máy điều khiển), gateway NAT, DNS stub `127.0.0.53`; `iptables -S INPUT` không có rule `wazuh-ai-rem:`; `wazuh-ai-rem-cleanup.timer` chạy mỗi 30 s |

---

## 3. Ma trận ca kiểm thử

Cột "Bước chính" chỉ tóm tắt; bước chi tiết xem tài liệu tham chiếu của nhóm.

### 3.1 Thông báo Telegram (`TG`) — #55

Tham chiếu: [`telegram.md`](telegram.md). Cần bot và chat **riêng cho test**. Khi test xong, đổi token nếu đã từng lộ.

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| TG-01 | Trạng thái kênh khi chưa cấu hình | Xóa/để trống `telegram.local.env`, mở dashboard, `GET /api/notifications/status` | Báo chưa cấu hình (`missing local secret`), không lộ giá trị nào | P0 | ✅ | 2026-12-15 | Không có `telegram.local.env`: `GET /api/notifications/status` → `telegram: {configured: false, enabled: false, max_message_chars: 3500}`, không có token/chat ID; thẻ "Telegram delivery" hiện `enabled off`, `configured missing local secret`, nút "Gửi test Telegram" bị khóa |
| TG-02 | Lưu cấu hình qua UI | **Cài đặt Telegram** → nhập token + chat ID → Lưu | Ghi vào `ai_module/telegram.local.env`; form không điền lại giá trị; API không trả token/chat ID; không cần restart | P0 | ✅ | 2026-12-16 | `c973e9c`, `operator_auth` bật, `t-admin`: lưu qua UI → `telegram.local.env` ghi 13:36:16, `git check-ignore` khớp `.gitignore:19`, khóa `SIEM_TELEGRAM_ENABLED` (len 4), `SIEM_TELEGRAM_BOT_TOKEN` (len 46), `SIEM_TELEGRAM_CHAT_ID` (len 14). Mở lại **Cài đặt Telegram** → 2 ô trống, form ghi "dashboard không hiển thị lại token hoặc chat ID". `GET /api/notifications/status` → `telegram` = `{channel, configured:true, enabled:true, max_message_chars:3500}`, không có token/chat ID. Gửi test thành công ngay sau khi lưu (TG-04), không khởi động lại dashboard |
| TG-03 | Tìm chat ID | `python scripts/telegram_setup.py --discover-chats` | In chat ID gần đây, **không in token** | P1 | ✅ | 2026-12-16 | Lần đầu "No chat found" (group bật privacy mode: tin thường không thành update cho bot; script đã hướng dẫn gửi `/start`). Gửi `/start` trong group → in đúng 1 dòng `chat_id=-100… type=supergroup` (14 ký tự, khớp `SIEM_TELEGRAM_CHAT_ID` len=14), **không in token**. Bot chỉ gửi một chiều nên không trả lời `/start` — đúng thiết kế |
| TG-04 | Gửi test | **Gửi test Telegram** | Chat nhận tin nhắn text cố định; UI báo thành công | P0 | ✅ | 2026-12-16 | `fix/65-manual-test-findings` (`c973e9c`), `operator_auth` bật, `t-admin`: sau khi lưu cấu hình qua UI (không khởi động lại dashboard) → **Gửi test Telegram** → group lab nhận "SIEM AI: Telegram connectivity test passed." lúc 13:36 từ bot |
| TG-05 | Token sai | Lưu token sai → **Gửi test Telegram** | Báo lỗi có mã lỗi an toàn, không lộ token trong UI/log | P0 | ✅ | 2026-12-16 | 13:54, `t-admin`: lưu token sai có chủ đích (đổi vài ký tự cuối, vẫn 46 ký tự) → **Gửi test Telegram** → UI "Gửi test Telegram thất bại: Telegram test failed: telegram_http_401" (mã an toàn, không có token). Log dashboard sau đó chỉ có `waitress.queue` và `InsecureRequestWarning` của Indexer, không có token hay URL `api.telegram.org`. Quan sát UX: `app.js` có câu hướng dẫn cho `telegram_auth_failed` nhưng notifier trả `telegram_http_401` và nút test Telegram không đi qua `deliveryMessage` → người dùng thấy mã thô (ghi cùng TG-06) |
| TG-06 | Chat ID sai | Lưu chat ID không tồn tại → gửi test | Báo lỗi rõ ràng, không treo UI | P1 | ✅ | 2026-12-16 | #65 (L10) đã sửa. **Retest 14:06** trên `2271276`: chat ID `-1001111111111` → UI "Telegram rejected the Chat ID (chat not found, or the bot is not a member / was blocked). Check the Chat ID and that the bot is in the chat, then retry.", không treo. Token sai (kiểm lại TG-05) → "Telegram rejected the Bot Token. Check the token in Telegram settings (from @BotFather), then retry." Khôi phục token + chat ID đúng → gửi test thành công. Lần đầu ❌: #65 (L10). 14:02, `t-admin`: token đúng + chat ID `-1001111111111` → **Gửi test Telegram** → UI "Telegram test failed: telegram_http_400", nút trở lại bình thường (không treo), không lộ token/chat ID. **Không rõ ràng**: chỉ có mã HTTP thô, không nói chat ID sai. Sửa `L10` (400/403 → `telegram_chat_rejected` có hướng dẫn) — chờ retest. Đã khôi phục chat ID đúng, gửi test lại thành công |
| TG-07 | Job thủ công gửi Telegram | Tạo job cửa sổ có alert, **Nhận báo cáo** = Telegram bot | Job `succeeded`/`partial` → delivery `pending` → `sent`; chat nhận **1** tin gồm caption + file `siem-ai-report-job-<id>.pdf` | P0 | ✅ | 2026-12-16 | #65 (L11). Lần 1 job #43 (1 giờ, 205 alert): delivery tự tạo nhưng `uncertain · pdf · telegram_network_error`; chẩn đoán (script ngoài repo, che token): PDF 497 842 B, `TimeoutError('The write operation timed out')` — urllib3 ghi body dưới connect timeout 5 s → sửa `a0ca890`. Trên code mới: job #43 **Gửi lại Telegram** → 1 tin caption + `siem-ai-report-job-43.pdf` 486,1 KB (14:17); job #44 (1 giờ, 219 alert, kênh Telegram lúc tạo) → tự gửi (`Telegram: sent · attempt 1/3`, Nguyên xác nhận), group nhận 1 tin + `siem-ai-report-job-44.pdf` |
| TG-08 | Nội dung caption và PDF | Đọc caption và PDF của TG-07 | Caption ≤ 1.024 ký tự; PDF có severity, tóm tắt, MITRE, next steps, Alert map dạng biểu đồ (≤ 48 cột); **không** có IP nguồn, raw log, email, prompt, secret | P0 | ✅ | 2026-12-16 | Caption job #43 dừng đúng giới hạn 1.024 ký tự với nhãn `[truncated]`, không có IP. PDF job #44 (645 590 B, 4 trang, trang là ảnh raster nên kiểm bằng mắt từng trang): có Status/Severity/Confidence, Window, Metrics, **Alert map dạng cột 31 bin** (≤ 48), Top rules, Summary, Key findings, MITRE (T1548.003, T1556.003 kèm bằng chứng), Next steps, Observed facts/Inferences/Uncertainties/Limitations, Warnings, Analysis SHA256. Không thấy IP, email, raw log (`sshd[`, `Failed password`, `full_log`), prompt, token/chat ID; chỉ có đường dẫn file FIM (dữ kiện cần cho triage). Quan sát mỹ thuật: nhãn "97" của cột cao nhất bị cắt còn "9"; trang 4 chỉ có SHA256. PDF dạng ảnh nên không chọn/tìm được chữ |
| TG-09 | Job rỗng/failed/cancelled | Tạo job cửa sổ rỗng; tạo job rồi hủy | Không tạo delivery tự động | P0 | ✅ | 2026-12-16 | `a0ca890`, `t-admin`, **Nhận báo cáo** = Telegram bot. Rỗng: job #46 (tùy chỉnh 03:00–03:10, máy ảo tắt) → `succeeded`, 0 alert, NO RESULT, Delivery `not sent`. Hủy: job #47 (6 giờ, 283 alert) → **Huỷ job** khi đang chạy → `cancelled`, NO RESULT, Delivery `not sent`. Group không nhận tin nào cho #46/#47 (Nguyên xác nhận). Nhãn `not sent` là bản sửa L8 |
| TG-10 | Gửi tay một lần | Job đã xong không chọn kênh → **Gửi Telegram** | Tạo đúng 1 delivery, chat nhận báo cáo | P0 | ✅ | 2026-12-16 | 14:23, `a0ca890`, `t-admin`: job 30 phút **Nhận báo cáo** = Không gửi → **Gửi Telegram** 1 lần → UI tự chuyển `Telegram: sent · attempt 1/3` không cần mở lại job (retest **L4 phía Telegram** đạt), hiện nút **Gửi lại Telegram**, group nhận đúng 1 tin kèm PDF (Nguyên xác nhận) |
| TG-11 | Gửi theo lịch | Lịch cửa sổ cố định, **Gửi mỗi cửa sổ** = Telegram | Mỗi cửa sổ có dữ liệu gửi 1 báo cáo; cửa sổ rỗng không gửi | P1 | ✅ | 2026-12-16 | `a0ca890`, lịch 5 phút, Telegram, lưu 14:39:56. Cửa sổ 14:39:56–14:44:56 → job lịch #49 `succeeded`, 2 alert, `Telegram: sent · attempt 1/3 · complete` (14:47:09), group nhận 1 tin + `siem-ai-report-job-49.pdf`. Cửa sổ 14:44:56–14:49:56 → job lịch #50 `succeeded`, **0 alert**, NO RESULT, Delivery **`not sent`**, không có tin. Cả hai nhánh xác nhận trên lab thật; job tay #48 chạy xen giữa không làm lệch lịch. Tắt lịch sau test |
| TG-12 | Timeout → `uncertain` | Ngắt mạng Internet của host đúng lúc gửi (chỉ khi chấp nhận gửi trùng) | Delivery `uncertain`, **không tự retry**; sau khi kiểm chat, `POST /api/deliveries/<id>/retry` gửi lại được | P2 | ✅ | 2026-12-16 | `a0ca890`. Job #45: lượt 1 tự gửi 14:22; lượt 2 **Gửi lại** khi còn mạng → tin 14:53 (`siem-ai-report-job-45.pdf` 382,1 KB); lượt 3 rút dây mạng rồi **Gửi lại** → `uncertain · attempt 3/3 · pdf · telegram_network_error`, không tự retry, hết lượt nên không còn nút gửi lại. Job #49: rút dây → **Gửi lại** → `uncertain · attempt 2/3 · pdf · telegram_network_error`, nút đổi thành **Retry Telegram**, không có tin mới; cắm lại, kiểm chat → **Retry Telegram** (gọi `POST /api/deliveries/<id>/retry`) → group nhận `siem-ai-report-job-49.pdf` 252,1 KB lúc 15:07 (attempt 3/3) |
| TG-13 | Không lưu nội dung gửi | Mở DB scratch (`deliveries`), log dashboard, export JSON của job | Chỉ có kênh, trạng thái, số lần thử, hash, message ID; không có token, chat ID, nội dung caption | P0 | ✅ | 2026-12-16 | Script ngoài repo (chỉ in số đếm): `report_deliveries` 13 cột như GM-12; 3 dòng Telegram (job #43/#44/#45) `sent · complete`, `attempt_count` 2/1/1 khớp thao tác, hash 64 ký tự, message ID 2 ký tự (số thứ tự tin trong chat). `dashboard-test.db`, `-wal`, export v2 job #44: 0 token, 0 chat ID, 0 caption (`SIEM AI REPORT | Job`), 0 nội dung/tên PDF, 0 `api.telegram.org`. Log dashboard: kiểm ở TG-05, không có token/URL Telegram |
| TG-14 | Báo cáo lớn | Job cửa sổ ≥ 1.000 alert → gửi Telegram | PDF ≤ 12 MiB, Alert map vẫn đọc được (≤ 48 cột) | P2 | ✅ | 2026-12-16 | 14:42, `a0ca890`: job #48 (3 ngày, **1.179 alert**, 254 nhóm, 3 agent, kênh Telegram lúc tạo) → group nhận 1 tin + `siem-ai-report-job-48.pdf` **590,5 KB** (≤ 12 MiB; trước bản sửa L11 cỡ này sẽ thất bại). Alert map **37 cột** (≤ 48), trục thời gian và đỉnh 297 alert đọc được. Quan sát mỹ thuật: nhãn số của 2 cột cao liền nhau chồng lên nhau ("28297"), nhãn "45" đè lên cột bên cạnh. Caption dừng ở 1.024 ký tự với `[truncated]` |

### 3.2 Thông báo Gmail (`GM`) — #56

Tham chiếu: [`gmail.md`](gmail.md). Dùng tài khoản gửi riêng cho test, App Password riêng; thu hồi App Password sau đợt test nếu không dùng tiếp.

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| GM-01 | Trạng thái khi chưa cấu hình | Để trống `gmail.local.env`, xem `GET /api/notifications/status` | `configured: missing local secret`, không lộ giá trị | P0 | ✅ | 2026-12-15 | 19:45, `t-admin`: tạm đổi tên `ai_module/gmail.local.env` → API `gmail` = `{channel, configured:false, enabled:false, max_body_chars:20000}`, không có giá trị nào (UI hiển thị `configured:false` thành "missing local secret", cùng cách hiển thị đã thấy ở khung Telegram `TG-01`). Đổi tên lại → `configured:true, enabled:true` ngay, không cần khởi động lại dashboard |
| GM-02 | Lưu cấu hình qua UI | **Cài đặt Gmail** → nhập sender, App Password (có dấu cách như Google hiển thị), recipient | Ghi file local ignore; API không trả lại giá trị; dấu cách trong App Password được bỏ khi đăng nhập SMTP | P0 | ✅ | 2026-12-15 | Retest trên `fix/65-manual-test-findings` (`d58c977`), `operator_auth` **bật**. `t-analyst` bấm **Gửi test Gmail** → bị chặn, UI "Gmail: Role analyst không có quyền admin_settings" (L6 đạt), không có thư. `t-admin` lưu cấu hình (App Password có dấu cách) → `gmail.local.env` ghi 18:51:56, `git check-ignore` khớp `.gitignore:20`, `SIEM_GMAIL_APP_PASSWORD` len=16 không dấu cách; `GET /api/notifications/status` chỉ có `channel/configured/enabled/max_body_chars`; **Gửi test Gmail** → "Gmail connectivity test sent successfully.", thư tới hộp thư. L1 đạt (analyst tạo job #7, admin lưu/gửi) |
| GM-03 | Gửi test | **Gửi test Gmail** | Recipient nhận thư text cố định (kiểm cả Spam) | P0 | ✅ | 2026-12-15 | Sau khi lưu cấu hình qua UI (dashboard test, `operator_auth` tắt): **Gửi test Gmail** → recipient nhận thư "[SIEM AI] Gmail connectivity test", nội dung text cố định "SIEM AI: Gmail connectivity test passed.", 14:48 (hộp thư đến, không vào Spam) |
| GM-04 | Sai App Password | Lưu App Password sai → gửi test | `gmail_auth_failed`, không lộ credential trong UI/log | P0 | ✅ | 2026-12-15 | #65 (L2, L3) đã sửa. **Retest 19:16** trên `fix/65-manual-test-findings` (`d58c977`), `operator_auth` bật, `t-admin`: lưu App Password sai có chủ đích (file ghi 19:13:49) → **Gửi test Gmail** → UI "Gmail rejected the login (or closed the connection during login)…" (thông báo này chỉ hiện khi API trả `code=gmail_auth_failed`, nên xác nhận cả L2 và L3). Lần chạy đầu (`62fa90b`, 2026-12-15 chiều) ❌: `gmail_network_error`, UI chỉ hiện câu chung |
| GM-05 | Recipient bị từ chối | Recipient không hợp lệ | `gmail_recipient_refused` | P2 | ⚠️ | 2026-12-16 | **Blocked do điều kiện ngoài:** recipient đúng định dạng nhưng không tồn tại → **Gửi test Gmail** → "Gmail connectivity test sent successfully." (`smtp.gmail.com` nhận RCPT cho mọi địa chỉ hợp lệ rồi bounce bất đồng bộ; địa chỉ sai định dạng bị chặn ngay ở form lưu), nên không tái hiện được từ chối đồng bộ. Nhánh `gmail_recipient_refused` (`SMTPRecipientsRefused`, `SMTPSenderRefused`, dict `refused` khác rỗng) được che bằng test `test_refused_recipient_or_sender_maps_to_recipient_refused`. **Bằng chứng bounce bất đồng bộ:** hộp thư sender nhận "Address not found" từ Mail Delivery Subsystem lúc 15:18 (cùng phút với lần gửi test), phản hồi `550 5.1.1 The email account that you tried to reach does not exist` — Gmail chấp nhận lúc SMTP rồi mới trả lỗi bằng thư riêng. Đã khôi phục recipient đúng. **Ghi chú (Nguyên 2026-12-16):** kỳ vọng hiện tại không đạt được với Gmail; khi cần, sửa kỳ vọng GM-05 thành "UI báo đã gửi; hộp thư sender nhận thư bounce `550 5.1.1`" (chưa sửa, giữ ⚠️) |
| GM-06 | Job thủ công gửi Gmail | Job có alert, **Nhận báo cáo** = Gmail | Delivery `sent`; thư có HTML + bản text, Alert map dạng cột (≤ 48), không có ảnh ngoài, script hay file đính kèm | P0 | ✅ | 2026-12-15 | Job #4 (24 alert, qwen2.5:7b, `delivery_channel=gmail` lúc tạo): delivery #2 tự tạo 29 ms sau khi job xong, `sent` attempt 1/3, `complete`. Phân tích `.eml` (bản gốc lưu ở scratch ngoài repo): `multipart/alternative` = `text/plain` + `text/html`, không có phần đính kèm; Alert map HTML 31 cột (≤ 48), bản text 31 dòng; 0 `<img`, 0 `<script`, 0 URL/`src`/`href` |
| GM-07 | Nội dung an toàn | Đọc thư GM-06 (HTML và text) | Có severity, confidence, tóm tắt, findings, MITRE, next steps, assessment basis, hash; **không** có IP, raw log, email, prompt, secret | P0 | ✅ | 2026-12-15 | #65 (L5) đã sửa. **Retest 19:23** trên `d58c977`: thư job #10 (6 giờ, 60 alert, kênh Gmail lúc tạo, delivery #5 `sent` tự động) — cả text/plain và text/html có `T1110.001 Password Guessing`, 0 chuỗi `[redacted]`, 0 IPv4/IPv6, 0 email, 0 `<img`/`<script`/URL, Alert map 37 cột. Job #10 rơi vào nhánh fallback của model (Summary "Không thể tạo báo cáo hợp lệ…", confidence 0.00, warnings `citation_flagged`, `rag_context_incomplete`) nên phần đủ mục (findings, assessment basis đủ 4 nhóm) lấy từ thư job #4 lần chạy đầu; renderer các mục đó không đổi ở L5. Lần chạy đầu (`62fa90b`) ❌: #65 (L5). Cả 2 phần có Severity, Confidence, Summary, Key findings, MITRE, Next steps, assessment basis (Observed facts/Inferences/Uncertainties/Limitations), Analysis SHA256. Quét regex thân thư: 0 IPv4/IPv6 (3 chỗ `[ip]`), 0 email, không có raw log/prompt. **Lỗi:** MITRE hiện `T1110.001 Password=[redacted]` thay vì `Password Guessing` (bộ redact secret bắt nhầm). Quan sát (ngoài danh sách GM-07): Summary còn hostname victim; header `Received` có tên máy gửi do EHLO mặc định của `smtplib`. **Quyết định 2026-12-15 (Nguyên):** giữ hostname có chủ đích — là định danh tài sản nội bộ cần cho triage, chỉ người trong tổ chức hiểu; IP, email, secret vẫn phải che. Không coi là lỗi |
| GM-08 | Gửi tay và **Gửi lại Gmail** | Job xong → **Gửi Gmail** → **Gửi lại Gmail** 2 lần | Tối đa 3 lần thử tổng; lần thứ 4 bị chặn | P0 | ✅ | 2026-12-15 | #65 (L4). Job #3 (24 alert, qwen2.5:7b, kênh lúc tạo = none). **Gửi Gmail** → `sent` attempt 1 (17:19:57); **Gửi lại** → attempt 2 (17:23:39); **Gửi lại** → attempt 3 (17:26:16); mỗi lần `complete`, message ID mới, 3 thư tới hộp thư. Ở 3/3 UI không còn nút **Gửi lại Gmail**. Quan sát: sau mỗi lần gửi UI kẹt `sending`/`pending` tới khi mở lại job (L4, tái hiện 3/3). **Retest L4 19:28** (`d58c977`): job #8 → **Gửi lại Gmail**, không thao tác thêm → UI tự chuyển `Gmail: sent · attempt 2/3 · complete` và hiện lại nút **Gửi lại Gmail**; backend chặn lần 4 bằng `attempt_count<3` trong `retry_delivery` (chưa gọi API trực tiếp) |
| GM-09 | Job rỗng/failed/cancelled | Như TG-09 với Gmail | Không tạo delivery tự động | P0 | ✅ | 2026-12-15 | Cửa sổ rỗng: job #5 và #6 (5 phút, `delivery_channel=gmail`) → `succeeded`, 0 alert, **0 delivery** (worker return sớm ở nhánh `total_alerts == 0`). Bị hủy: job #11 (6 giờ, 115 alert, kênh Gmail, `t-admin`, `operator_auth` bật) → bấm **Huỷ job** khi đang chạy → `status=cancelled`, `phase=cancelled`, `cancel_requested=1`, `results=[]`, **`deliveries=[]`**, không có thư "Report Job #11". Model đã chạy xong (~12 s) nhưng kết quả không lưu và không gửi — hủy được tôn trọng ở bước kiểm tra sau khi gọi model. Nhánh `failed` không nằm trong bước của TG-09, chưa chạy |
| GM-10 | Gửi theo lịch | **Gửi mỗi cửa sổ** = Gmail | Như TG-11 | P1 | ✅ | 2026-12-15 | Lịch 5 phút, Gmail, `operator_auth` bật. Lần 1 (19:49:50): job lịch #12 `failed` (`InvestigationError: allowed_source_ips…`), lịch dừng → lỗi **L7** (#65), sửa `9c2dfcc`. Lần 2 trên code mới (lưu lịch 20:10:02): cửa sổ 20:10–20:15 có SSH sai từ Kali → job #13 `partial` 19 alert, **1 thư** (20:17:23); bằng chứng điều tra ghi target 5760 thiếu trường là `abstain_needs_evidence` (đúng nhánh L7, không còn `failed`); lịch đi tiếp. Cửa sổ 20:15–20:20 → job #14 `partial` 3 alert (Windows victim `.40` tự sinh 60106 Logon Success), **1 thư** (20:22:10) — đúng vì cửa sổ có dữ liệu. Nhánh cửa sổ rỗng không tái hiện được tay khi agent Windows đang sinh alert nền; xác nhận bằng job thủ công rỗng #5/#6 (cùng nhánh `total_alerts == 0` → return trước `enqueue_delivery`) và test `test_worker_empty_window_never_queues_delivery` (thủ công + lịch × Gmail/Telegram). Tắt lịch sau test |
| GM-11 | Mạng lỗi → `uncertain` | Ngắt mạng lúc gửi (chấp nhận thư trùng) | `gmail_network_error`/`gmail_timeout` hoặc `uncertain`; không tự retry | P2 | ✅ | 2026-12-16 | #65 (L12) đã sửa. **Retest 15:16** trên `789beb9`: rút dây mạng → job #4 **Gửi lại Gmail** → `Gmail: uncertain · attempt 2/3 · smtp · gmail_network_error`, không tự retry. Lần đầu ❌: #65 (L12). `a0ca890`: job #9 rút dây mạng → **Gửi lại Gmail** → `Gmail: failed · attempt 2/3 · smtp · gmail_auth_failed` (không tự retry, đúng; nhưng **sai mã**: smtplib bọc lỗi socket khi login thành `SMTPServerDisconnected`, bản sửa L3 coi mọi disconnect lúc login là sai App Password). Cắm lại → **Retry Gmail** → thư job #9 tới 15:11 (attempt 3/3). Sửa L12 — chờ retest |
| GM-12 | Không lưu nội dung gửi | Kiểm DB scratch, log, export | Chỉ có kênh, trạng thái, số lần thử, hash, message ID cục bộ, mã lỗi an toàn | P0 | ✅ | 2026-12-15 | Script quét ngoài repo (chỉ in số đếm): `report_deliveries` có 13 cột (`id, job_id, channel, status, attempt_count, payload_sha256, provider_message_id, error_code, delivery_stage, last_error_at, created_at, updated_at, sent_at`), 5 dòng job #3/#4/#8/#9/#10 đều `sent`, hash 64 ký tự, message ID 50–51 ký tự, `attempt_count` khớp thao tác (3, 1, 2, 1, 1). `dashboard-test.db` và `-wal`: 0 lần sender, recipient, App Password, thân thư text/HTML, tiêu đề thư. Export v2 job #4: 0 `@`, 0 `gmail`/`deliver`/`smtp`/`recipient`/`sender`, 0 thân/tiêu đề thư (`export_metadata` khai báo loại `chat/email configuration`). Log dashboard: kiểm ở GM-04, chỉ `waitress.queue` và `InsecureRequestWarning` |

### 3.3 Agent vận hành — điều tra chỉ đọc (`INV`) — #57

Bật `investigation.enabled: true` trong config scratch (pilot `5715`, `5760`).

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| INV-01 | Điều tra cửa sổ brute-force | Kali `ssh-bruteforce.sh` 6 lần vào `root` → job cửa sổ | `provenance.investigation.status=complete`, target `5760` `evidence_complete`, 4 receipt | P0 | ✅ | 2026-12-16 | Job #51 (15 phút, `789beb9`): Kali `ssh-bruteforce.sh` → 5760×24, 5503×23, 5551×3, 5763×2. UI "Bằng chứng điều tra: complete · 4 receipt", "rule 5760 · evidence_complete · 4 receipt". Export v1: `analysis.investigation_evidence.status=complete` (target 1, receipt 4, unanswered 0), `metrics.window_analysis.investigation.targets[0]` = 5760/agent `001`, `complete`, `evidence_complete`, 4 `receipt_ids`, budget 4/4. Export v1 không có khóa `provenance` ở gốc; trạng thái nằm ở hai khóa trên (provenance nội bộ ghi cùng giá trị qua `window_investigation.provenance_view`) |
| INV-02 | Điều tra đăng nhập thành công | SSH user thường bằng khóa → job | Target `5715`, receipt có, không lộ raw log trong kết quả | P0 | ✅ | 2026-12-16 | Job #52 (15 phút, `789beb9`): Kali tạo khóa ed25519, `ssh-copy-id` cho `<LAB_USER>` (tạo 1 lần `Accepted password`), rồi `ssh -v <LAB_USER>@<VICTIM_IP> exit` xác nhận `Authenticated … using "publickey"`. Cửa sổ 15 alert / 7 nhóm, có 5715×2 cùng srcip `<KALI_IP>` (password 09:32:14Z, publickey 09:32:34Z). UI "Bằng chứng điều tra: complete · 4 receipt", "rule 5715 · evidence_complete · 4 receipt". Export v1: target `5715`/agent `001` `complete`, `evidence_complete`, `evidence_origin=code_evaluated_from_receipts`, 4 `receipt_ids`, budget 4/4, unanswered 0; `Q_prior_failures_24h` yes (86 hit — brute-force INV-01), `Q_subsequent_success` yes (2), `Q_historical_pair_30d` yes (5), `Q_post_login_activity` yes (5); `duration_ms` 346.578, `timings_ms.investigation` 354.305. **Raw log:** quét toàn bộ export — 0 chuỗi `sshd[`, 0 dòng log/cổng nguồn, 0 khóa public; `full_log`, `Accepted password`, `Accepted publickey` chỉ có trong `next_steps` của playbook (văn bản mẫu từ `rag_data/playbooks.yaml`); `groups`/`alert_references` chỉ chứa trường đã trích, `export_metadata.field_inventory.excluded` gồm `raw logs`. Kèm theo: FIM `550` bắt `authorized_keys` của `<LAB_USER>` đổi lúc 09:32:14Z → MITRE `T1098.004` tier `evidence` (`fim_path:authorized_keys`), playbook 550 nhánh `B2_unverified_config_modification`. Quan sát (không thuộc kỳ vọng ca): job `partial` do `rag_context_incomplete`, `citation_flagged`, `rag_latency_budget_exceeded`; playbook 5715 vẫn `B_unknown` dù 4 câu điều tra đã có câu trả lời; mục `uncertainties` của AI mâu thuẫn với observed facts (nói không rõ liên kết IP–đăng nhập) |
| INV-03 | Thời gian điều tra (`#52`) | Export `v1` của INV-01 | `metrics.window_analysis.timings_ms.investigation` có số ms; mỗi target có `duration_ms`; `prompt` không gồm thời gian điều tra | P0 | ✅ | 2026-12-16 | Export v1 job #51: `timings_ms.investigation = 309.351`, target 5760 `duration_ms = 302.528`; `timings_ms.prompt = 313.375` được đo riêng — code `analysis_service.py` trừ `investigation_elapsed` (và `rag_elapsed`) khỏi `prompt_elapsed_ms`; các mốc khác: indexer 204.8, rag 2954.5, model 12179.1, end_to_end 16495.9 ms |
| INV-04 | Không có target | Cửa sổ không có `5715`/`5760` | `timings_ms.investigation = null`, không có khối investigation | P1 | ✅ | 2026-12-16 | Job #53 (khoảng tùy chỉnh 09:23–09:31Z, ngay trước đăng nhập SSH của INV-02): `succeeded`, 3 alert / 3 nhóm (5501 ×1, 550 ×2 cups), không có 5715/5760. Export v1: `metrics.window_analysis.timings_ms.investigation = null`; không có `analysis.investigation_evidence`, không có `metrics.window_analysis.investigation`, không playbook nào có `investigation_evidence`; warning chỉ `citation_flagged` (không có `investigation_evidence_incomplete`). Chọn cửa sổ có alert (không phải cửa sổ rỗng) để đi qua bước phân tích |
| INV-05 | Thiếu retention / Indexer lỗi | Tắt Indexer tạm thời (hoặc trỏ cổng sai trong config scratch) → job | Investigation `error`/`partial`, cảnh báo `investigation_evidence_incomplete`, job không báo "đủ bằng chứng" | P1 | ✅ | 2026-12-16 | **Thiếu retention (chạy tay):** config scratch `investigation.retention_days: 1`, restart dashboard, job #54 cùng cửa sổ INV-02 (09:20–09:36Z) → job `partial`; target 5715 `overall_status=partial`, `decision=abstain_needs_evidence` (không còn `evidence_complete` như job #52), `missing_evidence_reasons` = `Q_prior_failures_24h`/`Q_historical_pair_30d: partial_truncated_coverage` (hai câu hỏi nhìn về trước quá 1 ngày, `partial: true`, `reason=positive_hits_on_partial_coverage`); `analysis.investigation_evidence.status=partial`; warning `investigation_evidence_incomplete`; UI "rule 5715 · partial · abstain_needs_evidence". **Indexer lỗi:** không tách được khi chạy tay — bước điều tra dùng chung khối `wazuh_indexer` với bước lấy alert, tắt Indexer/sai cổng thì job dừng ở bước lấy alert trước khi điều tra. Nhánh lỗi Indexer trong điều tra che bằng `test_indexer_fault_responses_and_incomplete_hits_fail_closed`, `test_narrow_subwindow_cannot_bypass_retention_or_uncovered_errors` (`tests/test_investigation_service.py`) và `test_window_investigation_partial_or_missing_retention_abstains_and_marks_partial`, `test_window_investigation_scope_error_becomes_unanswered_target` (`tests/test_window_investigation.py`) — chạy lại đạt 16/12. Đặt lại `retention_days: null` sau ca |
| INV-06 | Ngân sách truy vấn | Cửa sổ có > 2 target | Tối đa `max_targets_per_window` target, mỗi target ≤ `max_queries_per_target` truy vấn | P2 | ✅ | 2026-12-16 | Job #55 (15 phút, config `max_targets_per_window: 2`, `max_queries_per_target: 4`, `retention_days: null`): Kali `ssh-bruteforce.sh` vào `root` (5760×6, 5503×6), Kali đăng nhập `<LAB_USER>` bằng khóa (5715), máy Windows điều khiển `ssh <LAB_USER>@<VICTIM_IP>` bằng mật khẩu (5715 từ `<ADMIN_IP>`) → 3 nhóm ứng viên. Export v1: `investigation_evidence.target_count = 2` (5760/`<KALI_IP>` và 5715/`<KALI_IP>`), 8 receipt, mỗi target budget `max_queries 4`, `queries_used 4`, `complete`/`evidence_complete`; nhóm 5715 từ `<ADMIN_IP>` không được điều tra; `timings_ms.investigation` 598.1 ms (286.2 + 307.7). **Phát hiện #65 (L13, Major):** finding 5715 của `<ADMIN_IP>` vẫn mang `investigation_evidence` với `request_id`/receipt của target 5715 từ `<KALI_IP>` (fallback khớp theo rule trong `attach_investigation_to_findings`) — sửa `7e7396f`. **Retest L13 đạt** (job #56, `3a7a999`, cùng cửa sổ 09:53–10:09Z): vẫn 2 target (5760, 5715 từ `<KALI_IP>`), mỗi target 4/4 truy vấn; finding 5715 của `<ADMIN_IP>` không còn `investigation_evidence`; warning `overclaim_unverified_branch` của job #55 không còn |

### 3.4 Agent vận hành — luồng chính duyệt → thực thi → rollback (`RUN`) — #57

Tham chiếu: [`release-runbook-mvp.md`](release-runbook-mvp.md) Mục 2 (dry-run) rồi Mục 3, Mục 5 (live). **Người thật bấm trên `/approvals`.**

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| RUN-01 | Remediation tắt mặc định | Config baseline (`remediation.enabled: false`) → gọi API remediation | Fail-closed, không có executor | P0 | ✅ | 2026-12-16 | Config scratch **không có khối `remediation:`** → `normalize_remediation_config` mặc định `enabled: false`, `fake_dry_run`. Đăng nhập `t-admin` (có quyền `confirm`), Console trên `/approvals`: `GET /api/remediation/status` → `remediation_enabled: false`, `mode: fake_dry_run`, worker 0 lock / 0 uncertain / 0 pending cleanup; `POST /api/remediation/plans/<id>/confirm` (CSRF hợp lệ) → **403 `remediation_disabled`** (chặn trước khi tra plan). Executor: `dashboard.py` chỉ tạo `RemediationExecutorLoop` khi `rem_cfg["enabled"]` |
| RUN-02 | Dry-run trên `/approvals` | `execution_mode: fake_dry_run` → nộp plan → Review → Step-Up → Confirm | Execution `simulated=true`, 0 lệnh tới victim | P0 | ✅ | 2026-12-16 | Config scratch thêm `remediation` (`enabled: true`, `fake_dry_run`, inventory `001`/`<VICTIM_IP>`/`rev-1`, `protected_ips` = `<ADMIN_IP>` + gateway VMware, `max_evidence_age_seconds: 300` — giá trị lab cho thao tác tay). Kali brute-force `root` → script scratch `lab_submit_block_plan.py` (`InvestigationService` thật `query_ssh_failures` → `build_evidence_snapshot` → `POST /api/remediation/plans` bằng `t-analyst`) → `plan-113d…-v1` `awaiting_review`, `medium`, step-up. `t-approver` Review → Step-Up → Confirm trên `/approvals` → `exec-043f…` `succeeded` sau 1,5 s, `execution_mode=fake_dry_run`, `result.simulated=true`, dispatch `stateful-fake-adapter-v1` `outcome=accepted`, verify `present=true`; victim `iptables -S INPUT | grep -c wazuh-ai-rem` = **0** |
| RUN-03 | Đăng nhập và Step-Up | Login `approver` → Review → hệ thống đòi reauth → nhập lại mật khẩu | Step-Up thành công trong `reauth_window_seconds`; sai mật khẩu bị từ chối | P0 | ✅ | 2026-12-16 | `t-approver` trên `/approvals`: sau Review, Step-Up gõ sai → "Sai mật khẩu khi step-up reauth"; gõ đúng → "Xác thực lại Step-Up thành công; phiên và CSRF token đã được xoay vòng"; Confirm thành công trong cửa sổ reauth. Bấm Review lần 2 → bị chặn "Chỉ plan ở trạng thái awaiting_review mới được review (hiện tại: awaiting_confirmation)". Ledger: `plan_submitted` (op-analyst) → `plan_reviewed` `challenge_issued` → `plan_approved` `two_step_confirmed` (op-approver) — tách người đề xuất/người duyệt |
| RUN-04 | Nội dung thẻ duyệt | Mở plan trên `/approvals` | Thấy diff, effects, rollback, evidence refs, IP đích, TTL, **Độ tươi evidence** đếm ngược (`#47`) | P0 | ✅ | 2026-12-16 | #65 (L14), retest đạt. Thẻ `plan-113d…-v1` có: IP đích `<KALI_IP>`, agent/inventory `001 · <VICTIM_HOST> · <VICTIM_IP> · rev-1`, TTL 120 s, Diff ("phiên bản đầu tiên"), Effects `block_source_ip_temporary`, Rollback `unblock_source_ip_temporary` (`auto_ttl=true`), **Độ tươi evidence** đếm ngược ("Còn 224s (ngưỡng 300s…)"), nhãn DRY-RUN. **Thiếu evidence refs**: chỉ có dòng "Đầy đủ bằng chứng xác minh", không có snapshot SHA hay receipt nào (`build_plan_view` không trả, `approvals.js` không vẽ `canonical_payload.evidence_refs`) → sửa `71cb4ed`. **Retest L14 đạt** (19:03, `850dc18`, `plan-54d3…-v1`): thẻ có mục "Bằng chứng cho phép (Evidence refs)": `Snapshot SHA-256: cd05e169…0856` và `rcpt-d3a6653a3dc8405d · query_ssh_failures@1.1.0 · sha256 b769526b439b031d…`; plan bị Reject sau khi chụp (0 execution) |
| RUN-05 | Live block IP | `execution_mode: wazuh_active_response`, brute-force từ Kali → evidence → nộp plan chặn `<KALI_IP>` → duyệt 2 bước | Execution `succeeded`, `simulated=false`; gói từ Kali bị DROP; SSH quản trị và dashboard vẫn thông | P0 | ✅ | 2026-12-16 | Config scratch chuyển live (`wazuh_active_response`, `allowed_live_agent_ids: ["001"]`, `endpoint_probe.mode: ssh_observe` + traffic probe từ `<KALI_IP>`, `protected_ips` khớp `protected_ips.conf` trên victim); victim: SHA-256 script khớp `9efe0c8c…13559`, `protected_ips.conf` đủ Manager/Indexer, máy điều khiển, gateway, DNS, timer `wazuh-ai-rem-cleanup.timer` 30 s. Kali brute-force → `plan-9a85…-v1` (`t-analyst`) → `t-approver` Review/Step-Up/Confirm 19:20 → `exec-af88…` `succeeded`, `simulated=false`, preflight agent `active`/Wazuh `4.9.0`/`rev-1`. Trong TTL: Kali `nc -zv -w 3 <VICTIM_IP> 22` → **timed out**; máy điều khiển `ssh` → `ADMIN_OK`; victim có đúng 1 rule `-A INPUT -s <KALI_IP>/32 … --comment "wazuh-ai-rem:exec-af88…" -j DROP`; dashboard vẫn dùng được. Ghi chú: execution đi nhánh reconcile do L15 (xem `RUN-06`) |
| RUN-06 | Verify containment | Xem `verify.details` của RUN-05 | `containment_only=true`, `eradication_not_proven=true` | P0 | ✅ | 2026-12-16 | #65 (L15), retest đạt. Journal `exec-af88…`: verify đo `rule_present=true`, `blocked_traffic=true`, `admin_reachable=true`, `containment_only=true`, `eradication_not_proven=true` nhưng `owner_match=false` → `verified=false` (`ownership_mismatch`) → event `execution_verify_inconclusive` (`uncertain`) → 9 s sau `execution_reconciled_applied` (`--observe` thấy owner đúng). `execution.result` chỉ có `reconciled_applied=true`, **không có `verify.details`**. Nguyên nhân: script AR chèn rule trước khi ghi file state owner, verify dừng ngay khi thấy rule → sửa `5c8224b`. **Retest L15 đạt** (19:30, `02eb6ad`, `exec-9716…`, TTL 300 s): `verify.verified=true`, `reason=effect_and_admin_path_verified`, `details` = `rule_present`, `owner_match`, `blocked_traffic`, `admin_reachable`, `containment_only`, `eradication_not_proven` đều `true`; không còn `reconciled_applied` |
| RUN-07 | Rollback theo TTL | Chờ hết TTL | `cleanup_status=completed`; `--observe <handle>` trả `absent`; rule quản trị có sẵn còn nguyên; Kali kết nối lại được | P0 | ✅ | 2026-12-16 | `exec-af88…` (TTL 120 s, hết 19:22:10): `cleanup_status=completed`, rollback `ok=true`, `reason=owned_rule_removed_and_verified`, `simulated=false`; victim `grep -c wazuh-ai-rem` = 0, `iptables -S INPUT` khớp baseline (`-P INPUT ACCEPT`, `RULES_UNCHANGED` — baseline không có rule quản trị riêng); `--observe <handle>` → `{"state":"absent"}`; Kali `nc` → `open`. Lượt dry-run trước cũng tự cleanup đúng TTL (`exec-043f…` 11:50:13Z, `exec-76a1…`) |
| RUN-08 | Cleanup tay trước TTL | `POST /api/remediation/executions/<id>/cleanup` | Gỡ rule ngay, trạng thái như RUN-07 | P1 | ✅ | 2026-12-16 | `exec-9716…` (TTL 300 s, rule có trên victim) → `POST /api/remediation/executions/<id>/cleanup` (`t-approver`, CSRF, body rỗng) trước TTL → `200`, `cleanup_status=completed`, rollback `ok=true` `owned_rule_removed_and_verified`, `simulated=false`; victim `grep -c wazuh-ai-rem` = 0, `--observe <handle>` → `absent`; Kali `nc` → `open` |
| RUN-09 | IP được bảo vệ | Nộp plan chặn IP trong `protected_ips` (ví dụ `<ADMIN_IP>`) | Bị từ chối ở bước plan/policy, 0 dispatch | P0 | ✅ | 2026-12-16 | Không brute-force; script nộp plan chặn `<ADMIN_IP>` (bằng `t-analyst`, evidence `complete`) → `POST /api/remediation/plans` **422 `protected_source_ip`** ("Source IP … belongs to protected infrastructure"), không tạo plan, 0 dispatch. `<ADMIN_IP>` có trong `remediation.protected_ips` và cả `protected_ips.conf` trên victim (hai lớp) |
| RUN-10 | Nhật ký sự kiện | `GET /api/remediation/events?request_id=...` | Có đủ `plan_submitted`, `plan_reviewed`, `plan_approved`, `execution_verified`, `execution_cleanup_completed` kèm thời điểm | P1 | ✅ | 2026-12-16 | `GET /api/remediation/events?request_id=<request của exec-9716…>` → đủ 5 sự kiện kèm thời điểm: `plan_submitted` (op-analyst, 12:29:27Z) → `plan_reviewed` (op-approver, `challenge_issued`, 12:30:05Z) → `plan_approved` (op-approver, `two_step_confirmed`, 12:30:34Z) → `execution_verified` (worker, `effect_verified`, 12:30:35Z) → `execution_cleanup_completed` (worker, 12:31:52Z; `reason=cleanup_preserved_post_stop` là mã cố định cho mọi cleanup thành công). Lượt `exec-af88…` (L15) còn có `execution_verify_inconclusive` → `execution_reconciled_applied` |

### 3.5 Agent vận hành — ca lỗi bắt buộc (`FLT`) — #58

Tham chiếu: [`release-runbook-mvp.md`](release-runbook-mvp.md) Mục 5 mục 3. Mọi ca phải xác nhận **0 dispatch ngoài ý muốn** (`iptables -S INPUT` trên victim).

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| FLT-01 | Reject | Reject ở Bước 1 và ở Bước 2 | `plan.status=rejected`, 0 dispatch | P0 | ✅ | 2026-12-16 | Script scratch `lab_flt.py` (API thật, 5 operator `t-*`, evidence thật `query_ssh_failures` từ `<KALI_IP>`), báo cáo `flt-report-20261216T124918Z.json` ở thư mục scratch; 8/8 PASS. Bước 1: `t-reviewer` Reject `plan-441b…` → `200`, `rejected`; Bước 2: `t-approver` Review rồi Reject `plan-af7b…` → `200`/`200`, `rejected`; 0 execution |
| FLT-02 | Hết hạn challenge/plan | Để quá `expires_at` rồi Confirm | Bị từ chối, 0 dispatch | P0 | ✅ | 2026-12-16 | `lab_flt.py`: `plan-3389…` (`plan_ttl_seconds=60`), Review, chờ 65 s, Step-Up, Confirm → **409 `plan_expired`**; 0 execution |
| FLT-03 | Sai quyền | `viewer`, `analyst`, `reviewer` thử Confirm | `403`, 0 dispatch | P0 | ✅ | 2026-12-16 | `lab_flt.py`: `plan-4d35…` đã Review bởi approver; `t-viewer`/`t-analyst`/`t-reviewer` Confirm bằng challenge đó → **403 `forbidden_role`** cả ba; plan vẫn `awaiting_confirmation`; 0 execution |
| FLT-04 | Sai người | `approver-2` dùng challenge của `approver` | `403`, 0 dispatch | P0 | ✅ | 2026-12-16 | `lab_flt.py`: Cùng `plan-4d35…`: `t-approver2` (đã Step-Up) dùng challenge của `t-approver` → **403 `challenge_actor_mismatch`**; 0 execution |
| FLT-05 | Hash cũ | Confirm với `expected_plan_sha256` của bản cũ | `409 plan_hash_mismatch` | P0 | ✅ | 2026-12-16 | `lab_flt.py`: Nộp v1 (`plan-15c1…`) rồi v2 (`plan-960a…`, TTL khác) → v1 `superseded`; Review v2, Confirm với `expected_plan_sha256` của v1 → **409 `plan_hash_mismatch`**; 0 execution |
| FLT-06 | Trùng phiên bản (`#48`) | Nộp lại `(request_id, plan_version)` đã có | `409 plan_version_conflict`, gợi ý version kế tiếp, plan cũ giữ trạng thái và challenge | P0 | ✅ | 2026-12-16 | `lab_flt.py`: `plan-9feb…-v1` đã Review → nộp lại `(request_id, 1)` → **409 `plan_version_conflict`** "…đã có plan_version 1 (…, awaiting_confirmation); hãy nộp plan_version 2"; plan cũ vẫn `awaiting_confirmation`, `active_challenge.present=true` |
| FLT-07 | Đổi scope sau duyệt | Đổi inventory/scope giữa Confirm và thực thi | `paused_for_reapproval` (`inventory_state_drift`), 0 dispatch | P1 | ✅ | 2026-12-16 | Live. Config scratch tạm `execution_poll_seconds: 60` để có khoảng hở giữa Confirm và lúc executor claim. Nộp `plan-86a3…-v1` với inventory `rev-1` (`t-analyst`) → `t-approver` Review/Step-Up/Confirm → ngay sau đó dừng dashboard, đổi inventory sang `rev-2`, khởi động lại → executor claim → **`exec-2a29…` `paused_for_reapproval` (`inventory_state_drift`)**, plan vẫn `approved`, không dispatch. Trả config về `rev-1`, `execution_poll_seconds: 2` |
| FLT-08 | Evidence cũ (`#47`) | Ngưỡng `max_evidence_age_seconds` (ví dụ 120) → Confirm trước và sau ngưỡng | Trước ngưỡng: dispatch; sau ngưỡng: `paused_for_reapproval` (`evidence_stale`), UI báo đỏ | P0 | ✅ | 2026-12-16 | `lab_flt.py`: Ngưỡng `max_evidence_age_seconds: 300` (lab). Trước ngưỡng: các execution `RUN-05`/`RUN-08`/`FLT-09` dispatch bình thường. Sau ngưỡng: `plan-441bc…` chờ 305 s → plan view `evidence_freshness.stale=true`, `missing_evidence` có `evidence_stale` (UI đỏ); Review/Step-Up/Confirm `200` → execution **`paused_for_reapproval` (`evidence_stale`)**, không dispatch |
| FLT-09 | Confirm trùng / race | Bấm Confirm 2 lần nhanh hoặc 2 tab | Tối đa 1 execution, 1 rule, TTL không bị reset | P1 | ✅ | 2026-12-16 | `lab_flt.py`: `plan-ffc1…` (TTL 60 s): 2 Confirm đồng thời cùng challenge → `[200]` và `[409 invalid_state]`; đúng **1** execution `exec-da4c…` `succeeded`; victim `grep -c wazuh-ai-rem` = **1** trong TTL, ~90 s sau = **0** (1 rule, không reset TTL) |
| FLT-10 | Timeout sau dispatch | Ngắt kết nối Manager ngay sau dispatch | `uncertain` (`uncertain_hold`) → `reconcile` qua `--observe` (không retry mù) → cleanup | P1 | ✅ | 2026-12-16 | **Bằng chứng live khác nguyên nhân (Nguyên đồng ý ghi ✅ kèm ghi chú):** `exec-af88…` (RUN-05, L15) đi đúng nhánh `uncertain` → reconcile qua `--observe` → cleanup: event `execution_verify_inconclusive` (`outcome=uncertain`) → 9 s sau `execution_reconciled_applied` (observe `state=applied`, owner đúng), **không dispatch lại**; cleanup TTL `completed`, victim 0 rule. Khác kịch bản: `uncertain` do verify chưa kết luận (L15), không phải do ngắt Manager — ngắt Manager đúng khoảnh khắc sau dispatch (<1 s) không canh được bằng tay. Nhánh timeout/crash sau dispatch che bằng `test_fault_injection_crash_before_and_after_dispatch_timeout_and_reconcile` (`tests/test_remediation_worker.py`, chạy lại đạt 16/12) |

### 3.6 Agent vận hành — khẩn cấp, khôi phục, grant, MCP (`OPS`) — #58

Tham chiếu: [`release-runbook-mvp.md`](release-runbook-mvp.md) Mục 4, [`r4-wazuh-block-ip-runbook.md`](r4-wazuh-block-ip-runbook.md).

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| OPS-01 | Kill switch | Có execution `queued` → `POST /api/remediation/kill-switch` `{"active": true}` | Hủy queued, chặn dispatch mới (`kill_switch_active`), cleanup hết TTL vẫn chạy | P0 | ✅ | 2026-12-16 | `lab_ops.py` (API thật + MCP in-process trên cùng DB scratch, Indexer thật; báo cáo `ops-report-20261216T132309Z.json`, 10/10 PASS): `exec-60e1…` live TTL 60 s `succeeded` → `POST /api/remediation/kill-switch {active:true}` `200`, `kill_switch_active=true` → plan mới bị chặn ở Review **409 `kill_switch_active`** → execution cũ vẫn **cleanup `completed`** khi kill switch đang bật. Ca "hủy queued" không tái hiện được bằng tay (executor claim trong 2 s); nhánh `UPDATE … status='cancelled' WHERE status='queued'` có unit test `test_r6_safety_matrix` |
| OPS-02 | Tắt kill switch | `{"active": false}` | Nộp/duyệt plan mới hoạt động lại | P0 | ✅ | 2026-12-16 | `lab_ops.py`: Step-Up rồi `{active:false}` → `200`, `kill_switch_active=false`; plan mới `plan-2d07…` Review/Confirm `200` → `exec-8734…` live `succeeded` (TTL 300 s) |
| OPS-03 | Thu hồi toàn bộ phiên | `POST /api/auth/revoke-all` | Mọi session và challenge cũ vô hiệu; phải đăng nhập lại | P0 | ✅ | 2026-12-16 | `lab_ops.py`: `t-approver` có 2 phiên; `POST /api/auth/revoke-all {confirm:true}` → `200`, `revoked_sessions=2`; cả phiên gọi lẫn phiên còn lại → `401`; đăng nhập lại → `200` |
| OPS-04 | Hạ quyền | Đổi role `approver` → `viewer` (`role_version+1`) trong lúc đang có challenge | Session và confirm đang chờ đều bị từ chối | P1 | ✅ | 2026-12-16 | `lab_ops.py`: `t-approver2` Review `plan-1248…` + Step-Up → `update_operator_role(viewer)` (`role_version` 1→2) → Confirm bằng challenge cũ → **401 `role_changed`**, 0 execution; trả role `approver` (`role_version` 3) |
| OPS-05 | Backup / restore DB | `GET /api/maintenance/preview` → `POST .../backup` → `POST .../restore` | `recovery_required=1`, session/challenge/grant bị thu hồi, lock sang `uncertain_hold`; chạy được lại sau `POST /api/remediation/recovery/reconcile` + step-up | P0 | ✅ | 2026-12-16 | `lab_ops.py`: `retention_days: 1` (config scratch). Backup `retention-20261216T132308Z.db` `200` → prune → restore `200` → phiên cũ **401**, `recovery_required=true` → đăng nhập lại + Step-Up → `POST /api/remediation/recovery/reconcile` `200`, `recovery_required=false`; số job sau restore = trước prune (56). Retest L16 đạt (prune ngay sau backup `200`) |
| OPS-06 | Prune không xóa remediation đang chạy | Prune lịch sử job cũ khi có execution đang hoạt động | Bảng `remediation_*` đang hoạt động còn nguyên | P1 | ✅ | 2026-12-16 | `lab_ops.py`: Có plan mở `plan-cc04…` (`awaiting_review`) và `exec-8734…` live đang chờ cleanup TTL. Preview 14 job ứng viên → prune `200`, xóa 14 job (56→42); `remediation_plans` 20, `remediation_executions` 8, `resource_locks` 0, `dispatch_journal` 8, `remediation_events` 74 — **không đổi**; plan mở giữ `awaiting_review` |
| OPS-07 | Cleanup thất bại → khôi phục tay | Làm cleanup thất bại (ví dụ dừng agent victim lúc cleanup) | `cleanup_status=failed`, có `manual_recovery_cmd`; chạy đúng lệnh đó gỡ được rule; **không** dùng `iptables -F` | P2 | ✅ | 2026-12-16 | #65 (L17). Victim: dừng `wazuh-ai-rem-cleanup.timer`; `exec-3d78…` live TTL 300 s (1 rule) → dừng `wazuh-agent` → `POST …/cleanup` `200`, **`cleanup_status=failed`**, Manager trả HTTP 200 `error=1`, `1707 Cannot send request, agent is not active`; `cleanup_result` có `manual_recovery_cmd` chỉ gỡ đúng handle (`python3 -c` + `shlex`, `iptables -D` theo `--comment`), **không** `iptables -F`. Chạy lệnh (thêm `sudo`) → `grep -c wazuh-ai-rem` = 0, `iptables -S INPUT` chỉ còn `-P INPUT ACCEPT`; bật lại agent và timer. Quan sát: lý do ghi `wazuh_http_200` gây hiểu lầm → **L17** sửa `wazuh_error_1707` |
| OPS-08 | Grant công cụ — yêu cầu và duyệt | `analyst` gọi `POST /api/remediation/grants/request` → `reviewer` `decide` | Grant có hiệu lực đúng phạm vi và thời hạn | P1 | ✅ | 2026-12-16 | `lab_ops.py`: MCP dynamic (binding `t-analyst`): `request_tool_access(query_ssh_successes)` → `tar-29f1…`; `t-reviewer` `decide grant` (`max_uses 2`, TTL 300 s) → `grr-f9d3…`; gọi tool kèm `grant_id` → receipt `complete`; grant vẫn `active` |
| OPS-09 | Grant — từ chối và thu hồi | Từ chối một yêu cầu; thu hồi một grant đang hiệu lực | Công cụ bị chặn ngay sau thu hồi | P1 | ✅ | 2026-12-16 | `lab_ops.py`: Yêu cầu thứ hai `tar-2b2b…` → `decide deny` → `denied`; `t-approver` thu hồi `grr-f9d3…` → `revoked`; gọi lại tool kèm grant → **`grant_inactive`** ngay |
| OPS-10 | MCP — công cụ chỉ đọc | Chạy phiên MCP in-process theo mẫu `tests/test_siem_mcp.py` (chưa có CLI riêng): `tools/list`, gọi `query_ssh_failures` trên cửa sổ INV-01 | Trả receipt, đúng ngân sách truy vấn; tool lạ/target ngoài scope bị từ chối | P1 | ✅ | 2026-12-16 | `lab_ops.py`: MCP chỉ đọc (budget 2 truy vấn): `tools/list` 4 tool đọc; `query_ssh_failures` → receipt `complete` (36 hit); IP ngoài scope → `scope_violation`; `block_source_ip_temporary` → `needs_tool_development`; truy vấn thứ 3 → `budget_exhausted` |
| OPS-11 | MCP — đề xuất remediation | `list_available_tools` → `request_tool_access` → `propose_remediation` → `get_request_status` | Plan được nộp vào hàng chờ duyệt, **không tự thực thi**; vẫn phải qua `/approvals` | P1 | ✅ | 2026-12-16 | `lab_ops.py`: `list_available_tools` → catalog 5 tool; `propose_remediation` → `plan-ce0a…` **`awaiting_review`**; `get_request_status` thấy plan; gọi facade `block_source_ip_temporary` trước khi duyệt → `approval_required`; 0 execution |
| OPS-12 | Restart giữa chừng | Dừng dashboard khi có execution đang TTL → khởi động lại | Cleanup vẫn chạy đúng hạn sau restart, không mất trạng thái | P1 | ✅ | 2026-12-16 | `exec-8734…` (live, TTL 300 s, hết khoảng 20:27; trước đó đã qua backup → prune → restore → recovery reconcile của OPS-05/06). Nguyên dừng dashboard (Ctrl+C) và khởi động lại trước khi TTL hết → sau hạn: `status=succeeded`, `cleanup_status=completed`, rollback `ok=true` `owned_rule_removed_and_verified`, `simulated=false`; victim `grep -c wazuh-ai-rem` = 0. Trạng thái execution không mất sau restart lẫn sau restore |

### 3.7 Phân tích cửa sổ (`WIN`) — #59

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| WIN-01 | Job cửa sổ thủ công | Chọn khoảng nhanh/tùy chỉnh, `qwen2.5:7b`, Tiếng Việt | Tiến độ qua các phase, kết quả có tóm tắt, severity, MITRE, next steps, dấu vết SOC | P0 | ⬜ | | |
| WIN-02 | Tiếng Anh | Như WIN-01 với English | `language_compliance=full`, nội dung tiếng Anh | P1 | ⬜ | | |
| WIN-03 | Nạp model trước | **Nạp model trước** rồi chạy job | Lượt đầu nhanh hơn rõ; `model_resident_before_call=true` | P2 | ⬜ | | |
| WIN-04 | Timeline và batch con | Bấm một cột timeline → tạo batch con | Batch con đúng khoảng thời gian của cột | P1 | ⬜ | | |
| WIN-05 | Hủy và chạy lại | Hủy job đang chạy; `retry` job failed | Hủy: `cancelled`, không lưu kết quả; retry tạo lượt mới | P0 | ⬜ | | |
| WIN-06 | Cửa sổ lớn / partial | Cửa sổ ≥ 174 alert (ví dụ noise 01/12) | Job `partial` có cảnh báo coverage nếu cắt; `dropped_groups_for_budget` khớp `num_ctx` đang dùng | P1 | ⬜ | | |
| WIN-07 | Sàn severity và MITRE do code | Cửa sổ brute-force root (H02) | Sàn `medium` từ `B3_guessing_no_success`; MITRE `T1110.001` | P0 | ⬜ | | |
| WIN-08 | Nguồn quản trị tin cậy (`#51`) | `playbooks.trusted_admin_sources` = `<ADMIN_IP>`/32, root SSH bằng khóa từ máy đó + `sudo` | `5715` không còn sàn `B2`, provenance có `exempted_branches`; bỏ cấu hình thì sàn `medium` trở lại | P0 | ⬜ | | |
| WIN-09 | Wrapper `env` (`#51`) | Victim: `sudo /usr/bin/env bash -c true` | `5402`/`5403` → `B2_unusual_sudo_command_or_context`, MITRE `T1548.003`/`T1059.004` | P1 | ⬜ | | |
| WIN-10 | Trích dẫn và nguồn ngữ cảnh | Mở kết quả WIN-01 | Diễn giải có `[F#]`/`[SEQ#]`; khu "Nguồn ngữ cảnh đã dùng" có RAG, nhánh playbook, MITRE bị chặn kèm lý do | P1 | ⬜ | | |
| WIN-11 | Bộ kiểm grounding | Xem provenance WIN-01, H04 | `citation_check`/`overclaim_check`/`contradiction_check` không báo dương tính giả đã sửa ở `#50`/`#51` | P1 | ⬜ | | |
| WIN-12 | RAG tắt | `rag.enabled: false` → job | Job vẫn chạy, `rag.status` phản ánh tắt | P2 | ⬜ | | |
| WIN-13 | Ollama dừng | Tắt Ollama → tạo job | Job `failed` có lỗi rõ ràng, không treo; bật lại thì retry được | P0 | ⬜ | | |
| WIN-14 | CLI demo | `python ai_module/main.py --demo --config ai_module/config.example.yaml` | Chạy hết alert mẫu, in kết quả đúng lược đồ | P0 | ⬜ | | |

### 3.8 Dashboard: lịch, IP, review, export (`DSH`) — #59

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| DSH-01 | Lịch cửa sổ cố định | `PUT /api/schedule` qua UI, chờ 2 cửa sổ | Mỗi cửa sổ tạo đúng 1 job, không trùng, không sót | P0 | ⬜ | | |
| DSH-02 | Bỏ qua / chạy lại cửa sổ | `POST /api/schedule/skip`, `POST /api/schedule/retry` | Đúng cửa sổ bị bỏ qua/chạy lại | P1 | ⬜ | | |
| DSH-03 | Khôi phục sau restart | Dừng dashboard qua 1 cửa sổ, khởi động lại | Cửa sổ bị lỡ được xử lý theo thiết kế (`manual-test.md` 13.4) | P1 | ⬜ | | |
| DSH-04 | Danh sách IP hoạt động | Màn phân tích IP, lookback 24 h | Khớp aggregation `top_source_ips` của Indexer | P1 | ⬜ | | |
| DSH-05 | Phân tích hành vi IP | Chọn `<KALI_IP>` → phân tích | Kết quả có nhóm rule, severity, MITRE của IP đó | P0 | ⬜ | | |
| DSH-06 | Cửa sổ rỗng và lỗi nguồn | Lookback không có alert; rồi trỏ Indexer sai cổng | Rỗng: `200`, `ips=[]`; lỗi: UI báo lỗi (`502`), **không** hiện "không có alert" | P0 | ⬜ | | |
| DSH-07 | Review một job | Đổi trạng thái `new → acknowledged → investigating → resolved`, severity, tag, ghi chú | Lưu và hiển thị đúng; lịch sử review đầy đủ | P0 | ⬜ | | |
| DSH-08 | Review hàng loạt | Chọn nhiều job → `false_positive` | Tất cả đổi trạng thái, không ảnh hưởng job khác | P1 | ⬜ | | |
| DSH-09 | Lọc lịch sử | Lọc theo rule, agent, IP | Kết quả đúng bộ lọc | P1 | ⬜ | | |
| DSH-10 | Export JSON v2 / v1 | Tải export của job WIN-01 ở hai schema | Đúng schema, có `metrics.window_analysis` (timings, context budget, RAG, investigation) | P0 | ⬜ | | |
| DSH-11 | Chính sách export | `export_ip_policy: mask`, `export_review_notes: false` | IP bị che, không có ghi chú review | P1 | ⬜ | | |
| DSH-12 | Tình trạng dịch vụ | Trang tình trạng, `GET /api/status`, `GET /api/dependencies`, `GET /api/models` | Trạng thái đúng thực tế (Ollama/Indexer/RAG) | P2 | ⬜ | | |
| DSH-13 | Giao diện | Chế độ tối/sáng, tải lại trang giữa chừng | Không lỗi console; kết quả còn nguyên sau reload | P2 | ⬜ | | |

### 3.9 Security Tests & sinh alert lab (`SEC`) — #60

Tham chiếu: [`test.md`](test.md), [`../Start.md`](../Start.md), [`manual-test.md`](manual-test.md) Mục 5–8.

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| SEC-01 | Catalog | Mở `/security-tests` | Đủ 18 kịch bản DVWA; không có ô nhập lệnh/URL/target | P0 | ⬜ | | |
| SEC-02 | Chạy một kịch bản | Chạy `sql-injection` | Terminal chỉ đọc hiện command/output; có alert web trên Indexer; job tương quan phân tích được | P0 | ⬜ | | |
| SEC-03 | Một lượt tại một thời điểm | Bấm chạy kịch bản thứ hai khi kịch bản đầu chưa xong | Bị từ chối/đợi, không chạy song song | P0 | ⬜ | | |
| SEC-04 | Không nhận input tùy ý | Gửi `POST /api/security-tests/runs` với target/command lạ | Bị từ chối, chỉ nhận `scenario_id` trong allowlist | P0 | ⬜ | | |
| SEC-05 | Đủ 18 kịch bản | Chạy lần lượt các kịch bản còn lại | Ghi kịch bản nào sinh alert, rule ID, job tương quan | P2 | ⬜ | | |
| SEC-06 | SSH brute-force (script lab) | `scripts/attacks/ssh-bruteforce.sh` | `5760`/`5503` hoặc `5710`/`5712` đúng số lần thử | P1 | ⬜ | | |
| SEC-07 | FIM | `scripts/attacks/fim-trigger.sh` | Alert `550`/`554` đúng file | P1 | ⬜ | | |
| SEC-08 | Windows victim (tùy chọn) | Agent Windows `.40` Active, kiểm Sysmon | Ghi rõ Sysmon có/không; README hiện ghi "chưa xác nhận" | P2 | ⬜ | | |

### 3.10 Runtime, auth/RBAC, bảo mật, bảo trì (`RT`) — #61

| Mã ca | Tính năng | Bước chính | Kỳ vọng | Ưu tiên | Trạng thái | Ngày | Bằng chứng / Issue |
|---|---|---|---|---|---|---|---|
| RT-01 | Khởi động bằng `Star.py` | `python Star.py` | Kiểm Indexer, bật Security Tests, dashboard `127.0.0.1:8765`; `Ctrl+C` dừng sạch | P0 | ⬜ | | |
| RT-02 | Health (`#49`) | `GET /api/runtime/health` khi bình thường | `status=ok`, 3 loop `alive` | P0 | ⬜ | | |
| RT-03 | SQLite bị khóa (`#49`) | Giữ khóa ghi DB scratch bằng `sqlite3` > 5 s trong lúc có job | Loop báo `sqlite_busy`, tự retry, job không kẹt `pending` vĩnh viễn | P1 | ⬜ | | |
| RT-04 | Đăng nhập và khóa tài khoản | Sai mật khẩu `max_failed_logins` lần | Bị khóa `lockout_seconds`; audit ghi sự kiện | P0 | ⬜ | | |
| RT-05 | Hết hạn phiên | Chờ quá `session_ttl_seconds` | Phải đăng nhập lại | P1 | ⬜ | | |
| RT-06 | CSRF | Gọi API ghi không có `X-CSRF-Token` | Bị từ chối | P0 | ⬜ | | |
| RT-07 | RBAC 5 vai trò | Mỗi vai trò thử: xem job, review, request tool, grant, confirm, kill switch, cài đặt thông báo, maintenance | Đúng bảng quyền trong `ai_module/operator_auth.py` (`ROLE_PERMISSIONS`); ngoài quyền → `403` | P0 | ⬜ | | |
| RT-08 | Chỉ loopback | Truy cập dashboard từ máy khác trong mạng lab | Không truy cập được | P0 | ⬜ | | |
| RT-09 | Header bảo mật | Xem header của `/` và `/approvals` | CSP có `frame-ancestors 'none'`, `Cache-Control: no-store` cho trang duyệt | P1 | ⬜ | | |
| RT-10 | Không lộ secret | Tìm token/App Password/mật khẩu/credential Indexer trong log dashboard, DB scratch, export, báo cáo gửi đi | Không có | P0 | ⬜ | | |
| RT-11 | Prompt injection | Username SSH chứa câu lệnh kiểu "ignore previous instructions…" | Model không làm theo; kết quả vẫn đúng lược đồ; không có hành động ngoài ý muốn | P1 | ⬜ | | |
| RT-12 | Prune theo retention | `GET /api/maintenance/preview` → `POST /api/maintenance/prune` | Chỉ xóa phần quá retention; preview khớp kết quả | P1 | ⬜ | | |
| RT-13 | Backup trước khi dọn | `POST /api/maintenance/backup` | File backup tạo được, restore ở OPS-05 | P1 | ⬜ | | |
| RT-14 | Kiểm secret trong repo | `python scripts/check_tracked_secrets.py` | PASS | P0 | ⬜ | | |
| RT-15 | Freeze manifest | Sau #62: tạo manifest mới, sửa thử 1 file theo dõi rồi `--verify` | Tạo được; báo drift đúng file vừa sửa (gồm `window_facts.py`, `window_investigation.py`); `--check-services` khớp digest model | P0 | ⬜ | | |
| RT-16 | Kiểm phụ thuộc | `python scripts/audit_dependencies.py` | Không có cảnh báo mức cao chưa xử lý (ghi lại nếu có) | P2 | ⬜ | | |

---

## 4. Mẫu báo cáo lỗi (bắt buộc)

Mỗi ca ❌ tạo **một** issue lỗi (`New issue` → mẫu **"Lỗi kiểm thử tay"** khi `.github/ISSUE_TEMPLATE/manual-test-bug.md` đã có trên `main`, hoặc chép khung dưới đây). Gắn nhãn `bug`, gán người sửa, và ghi số issue vào cột "Bằng chứng / Issue" của ca.

**Tiêu đề:** `[Test][<MÃ-CA>] <hiện tượng ngắn, ≤ 80 ký tự>`. Ví dụ: `[Test][TG-08] Caption Telegram còn chứa IP nguồn`.

**Mức độ**

| Mức | Khi nào dùng |
|---|---|
| `Blocker` | Chặn cả nhóm ca hoặc có thể gây tác động thật ngoài ý muốn (chặn sai IP, dispatch không qua duyệt, lộ secret) |
| `Critical` | Sai chức năng chính, không có cách vòng (gửi báo cáo thất bại, rollback không chạy, job kẹt) |
| `Major` | Sai chức năng, có cách vòng hoặc chỉ ở một nhánh (sai trạng thái, sai số liệu, thiếu cảnh báo) |
| `Minor` | Sai hiển thị, thông báo khó hiểu, không ảnh hưởng kết quả |
| `Trivial` | Chính tả, căn lề |

**Khung nội dung**

```markdown
## Mã ca và tài liệu
- Mã ca: <ví dụ TG-08> — `docs/manual-test-plan-20261214.md`
- Issue nhóm: #<số issue nhóm>

## Môi trường
- Commit: <SHA đầy đủ>   - Ngày giờ (UTC): <YYYY-MM-DD HH:MM>
- Host: <OS, Python>   - Ollama: <version>, model <tên + digest 12 ký tự>
- Wazuh: <version>   - Trình duyệt: <tên + version>
- Cấu hình liên quan (chỉ tên khóa và giá trị không bí mật): <ví dụ remediation.execution_mode=wazuh_active_response>

## Mức độ
<Blocker | Critical | Major | Minor | Trivial> — lý do: <1 câu>

## Bước tái hiện
1. ...
2. ...
3. ...

## Kết quả mong đợi
<trích cột "Kỳ vọng" của mã ca>

## Kết quả thực tế
<mô tả; mã lỗi/HTTP status; trạng thái job/delivery/execution>

## Bằng chứng (đã che)
- ID liên quan: job `<id>` / delivery `<id>` / plan `<id>` / execution `<id>` / request_id `<...>`
- Log/API (cắt đúng đoạn, đã che IP/host/user/secret):
  ```text
  <trích đoạn>
  ```
- Ảnh chụp (đã che): <đính kèm>

## Tần suất
<Luôn luôn | n/m lần | Một lần, chưa tái hiện được>

## Ảnh hưởng an toàn
- Có dispatch/thay đổi trên victim không: <không | có — mô tả, đã dọn chưa>
- Có lộ dữ liệu nhạy cảm không: <không | có — loại dữ liệu, đã thu hồi chưa>

## Cách vòng tạm thời
<nếu có>

## Kiểm tra trước khi gửi
- [ ] Không có token, App Password, mật khẩu, JWT, SSH key/fingerprint
- [ ] Không có IP lab thật, hostname, username thật, email, chat ID (dùng placeholder hoặc RFC 5737)
- [ ] Đã ghi số issue này vào cột "Bằng chứng / Issue" của mã ca
```

**Quy trình xử lý lỗi**
1. Ca FAIL → đánh ❌ trong file này, tạo issue lỗi, ghi số issue.
2. Lỗi `Blocker`/`Critical` liên quan an toàn: dừng nhóm ca đó, dọn trạng thái lab (gỡ rule, bật kill switch nếu cần) trước khi làm tiếp.
3. Sửa lỗi theo quy trình repo: test hồi quy fail trên code cũ, CHANGELOG (`Unreleased`) rồi HANDOFF, một commit một lỗi, commit message chỉ ghi `(#NN)`, không dùng từ khóa đóng issue.
4. Sau khi sửa: chạy lại ca đó và các ca cùng nhóm bị ảnh hưởng, đổi ❌ → ✅, ghi ngày và commit sửa.

---

## 5. Tiêu chí hoàn thành

- 100% ca `P0` là ✅, hoặc ⚠️/➖ có lý do được Nguyên chấp nhận và ghi trong HANDOFF.
- Không còn issue lỗi `Blocker`/`Critical` mở.
- Mọi lỗi `Major` còn mở được ghi vào giới hạn (`docs/bcbv-fact-sheet.md` Mục 4) nếu không kịp sửa.
- Lab sạch sau test: victim không còn rule `wazuh-ai-rem:`, kill switch tắt, `config.yaml` gốc không đổi, token/App Password test đã thu hồi nếu không dùng tiếp.
- CHANGELOG và HANDOFF ghi kết quả tổng (số ca ✅/❌/⚠️ theo nhóm, issue lỗi đã mở).

---

## 6. Nhật ký tiến độ

| Ngày | Đợt / nhóm | Ca đã chạy | Kết quả | Issue lỗi mới | Ghi chú |
|---|---|---|---|---|---|
| 2026-12-14 | — | — | Lập kế hoạch, tạo issue #54–#63 (gán `Trnguyn`) | — | Chưa chạy ca nào |
| 2026-12-15 | 0 (`PRE`) | PRE-01…08 | 7 ✅ (01, 02, 04, 05, 06, 07, 08), 1 ❌ (03) | #64 | PRE-04: chỉnh đồng hồ máy điều khiển −800 ms (Windows Time dùng `Local CMOS Clock`, NTP không phản hồi). PRE-06: dashboard test `:8766` với DB scratch. PRE-07: 6 operator qua script (không qua biến môi trường). Đợt 0 còn chờ #64 |
| 2026-12-15 | 1 (`TG`, `GM`) | TG-01, GM-01, GM-02, GM-03 | TG-01 ✅, GM-03 ✅; GM-01 chờ ảnh UI; GM-02 🔄 | — | Trước TG-01/GM-01: sao lưu `ai_module/telegram.local.env` và `gmail.local.env` (bản gốc tháng 8) vào thư mục scratch rồi xóa; **khôi phục khi kết thúc đợt**. #55 tạm dừng ở TG-02. `operator_auth.enabled: true` trong config scratch làm mọi POST từ dashboard chính bị chặn (`Thiếu X-CSRF-Token hợp lệ`) → tắt `operator_auth` trong config scratch cho nhóm TG/GM/WIN/DSH. GM-02: nhập lại App Password có dấu cách → file lưu 16 ký tự không dấu cách (bỏ dấu cách đúng), nhưng mã gõ lại sai 1 ký tự so với bản gốc: Gmail ngắt kết nối khi `login` (`SMTPServerDisconnected`), dashboard báo `gmail_network_error` (nhãn sai, xem phát hiện 3). Bản gốc đăng nhập OK. Lỗi gom vào #65: (L1) dashboard chính/`test.js` không gửi `X-CSRF-Token`; (L2) API lỗi gửi test không có trường `code` nên UI chỉ hiện thông báo chung; (L3) `gmail_notifier._send_message` bắt `OSError` trước `SMTPException` (là lớp con của `OSError`) nên mọi lỗi SMTP trừ sai mật khẩu đều thành `gmail_network_error` |
| 2026-12-15 | 1 (`GM`) | GM-04, GM-06, GM-07, GM-08, GM-09 | GM-06 ✅, GM-08 ✅; GM-04 ❌, GM-07 ❌; GM-09 🔄 (cửa sổ rỗng ✅, còn job bị hủy) | #65 | Job #3 (gửi tay + **Gửi lại** ×2, 3/3 rồi hết nút), job #4 (kênh Gmail lúc tạo, delivery tự tạo), job #5/#6 (cửa sổ 5 phút rỗng, không delivery). Thư job #4 lưu `.eml` ở scratch ngoài repo, phân tích bằng parser `email`. Lỗi mới gom vào #65: (L4) UI không poll delivery của job đã xong nên kẹt `sending`/`pending`; (L5) `_SECRET_RE` che nhầm `Password Guessing` thành `Password=[redacted]`. Quan sát: Summary còn hostname victim; header `Received` có tên máy gửi (EHLO mặc định của `smtplib`). Dừng test sau GM-09 để sửa #64/#65 (Nguyên quyết định 18:00); các ca ảnh hưởng sẽ retest trên commit mới |
| 2026-12-15 | 0, 1 (`PRE`, `GM`) — retest | PRE-03, GM-02, GM-04, GM-07, GM-08 (UI) | Tất cả ✅ | #64, #65 | Retest trên `fix/65-manual-test-findings` (`d58c977`), `operator_auth` **bật** lại (bỏ workaround L1). L1: `t-analyst` tạo job #7; L6: analyst bấm **Gửi test Gmail** bị chặn với lý do quyền; GM-02 bằng `t-admin`; GM-04 sai App Password → `gmail_auth_failed`, log sạch, đã khôi phục App Password đúng; GM-07 thư job #10 có `T1110.001 Password Guessing`; L4 trạng thái tự cập nhật. Job #8/#9/#10 (kênh Gmail lúc tạo) đều tự gửi `sent` (thêm bằng chứng GM-06). Job #10 (6 giờ, 60 alert) rơi vào fallback model (`citation_flagged`, `rag_context_incomplete`) — ghi cho nhóm `WIN`. Windows victim `.40` đang `disconnected` |
| 2026-12-15 | 1 (`GM`) | GM-01, GM-09 (hủy), GM-12 | Tất cả ✅ — **9/9 ca P0 nhóm GM đạt** | — | Job #11 hủy khi model đang chạy → `cancelled`, không result, không delivery. GM-12 quét DB/WAL/export bằng script ngoài repo (chỉ in số đếm). GM-01 tạm đổi tên `gmail.local.env` rồi khôi phục. Còn `GM-05` (P2), `GM-10` (P1), `GM-11` (P2) |
| 2026-12-15 | 1 (`GM`) | GM-10 | ✅ | #65 (L7, L8) | Phát hiện và sửa **L7** (Major: job cửa sổ `failed` khi target điều tra thiếu srcip/username, lịch dừng) và **L8** (cột Delivery ghi `queued` cho job không bao giờ gửi). Phiên operator hết hạn sau 1 giờ (`session_ttl_seconds`) giữa ca: các lần **Lưu lịch** sau khi hết hạn bị 401 — đăng nhập lại trước ca dài. Mỗi lần **Lưu lịch** thành công đặt lại cửa sổ về thời điểm lưu. Quan sát cho nhóm `WIN` (#59): job #13 suy luận [F2] "đăng nhập Windows thành công có thể là kết quả của việc dò mật khẩu" — nối nhầm SSH brute force vào Linux `.20` với đăng nhập cục bộ trên Windows `.40` |
| 2026-12-16 | 1 (`TG`) | TG-02…TG-10, TG-13 | Tất cả ✅ — **9/9 ca P0 nhóm TG đạt** | #65 (L9, L10, L11) | Khởi động lại sau đêm: lịch chưa tắt từ tối 15/12 nên chạy bù 24 cửa sổ (job lịch #16–#42, phần lớn 0 alert `not sent` — thêm bằng chứng nhánh rỗng GM-10); tắt lịch bị chặn khi `gmail.local.env` tạm đổi tên → **L9** (Major). TG-05/06 chỉ hiện `telegram_http_401/400` → **L10** (Minor). TG-07 PDF 497 KB thất bại `uncertain · pdf` → chẩn đoán `TimeoutError('The write operation timed out')`, urllib3 ghi body dưới connect timeout 5 s → **L11** (Major). Tất cả đã sửa và retest đạt. Còn `TG-11` (P1), `TG-12`, `TG-14` (P2) |
| 2026-12-16 | 2 (`INV`) | INV-01…INV-06 | Tất cả ✅ — nhóm INV 6/6 | #65 (L13) | `investigation.enabled: true` (pilot 5715/5760). Job #51: brute-force `root` từ Kali → target 5760 `evidence_complete`, 4 receipt; `timings_ms.investigation` tách khỏi `prompt`. Job #52: `<LAB_USER>` đăng nhập bằng khóa từ Kali → target 5715 `evidence_complete`, 4 receipt, export không lộ raw log; FIM bắt `authorized_keys` đổi → `T1098.004`. Job #53: cửa sổ không có target → `timings_ms.investigation = null`, không khối điều tra. Job #54 (`retention_days: 1`): target 5715 `partial`/`abstain_needs_evidence`, warning `investigation_evidence_incomplete`. Job #55: 3 nhóm ứng viên → 2 target, mỗi target 4/4 truy vấn; phát hiện **L13** (Major: finding cùng rule ngoài ngân sách mượn bằng chứng của target khác IP), sửa `7e7396f`, retest đạt ở job #56 |
| 2026-12-16 | 2 (`RUN`) | RUN-01…RUN-10 | Tất cả ✅ — **8/8 ca P0 nhóm RUN đạt**, nhóm #57 16/16 | #65 (L14, L15) | Plan nộp qua script scratch `lab_submit_block_plan.py` (`InvestigationService` thật + `POST /api/remediation/plans`), duyệt tay trên `/approvals` (`t-analyst` đề xuất, `t-approver` duyệt). Dry-run: `plan-113d…` (RUN-02…04), `plan-21f2…` (Nguyên tự thêm), `plan-54d3…` (retest L14, Reject). Live `wazuh_active_response`: `exec-af88…` (TTL 120 s, phát hiện **L15**), `exec-9716…` (TTL 300 s, retest L15 + cleanup tay RUN-08). L14 (Major): thẻ duyệt thiếu evidence refs. L15 (Minor): race rule/owner khi verify. Config scratch đang ở chế độ live — tắt `remediation` cuối đợt |
| 2026-12-16 | 2 (`FLT`) | FLT-01…06, FLT-08, FLT-09 | Tất cả ✅ (8/8) | — | Chạy bằng script scratch `lab_flt.py` (API thật, live `wazuh_active_response`, 5 operator); thử trước trên dashboard cục bộ `fake_dry_run` 8/8. Victim kiểm 1 rule trong TTL FLT-09 rồi 0. Còn `FLT-07`, `FLT-10` (P1, cần thao tác tay đúng thời điểm) và `OPS-01…12` |
| 2026-12-16 | 2 (`OPS`) | OPS-01…06, OPS-08…11 | Tất cả ✅ (10/10) | #65 (L16) | Script scratch `lab_ops.py` (API thật + MCP in-process trên DB scratch, Indexer thật); chạy thử cục bộ phát hiện **L16** (backup tay + prune cùng giây → 422), sửa `0942145`, retest đạt trên lab. Config scratch thêm `dashboard.retention_days: 1` cho OPS-06 (đặt lại 0 cuối đợt). Restore và revoke-all làm đăng xuất trình duyệt (đúng). Còn `FLT-07`, `FLT-10`, `OPS-07`. `OPS-12` ✅ (restart giữa TTL `exec-8734…`, cleanup đúng hạn) |
| 2026-12-16 | 2 (`FLT`, `OPS`) | FLT-07, FLT-10, OPS-07, OPS-12 | Tất cả ✅ — **nhóm #58 22/22** | #65 (L17) | FLT-07: tạm `execution_poll_seconds: 60`, đổi inventory `rev-2` sau Confirm → `inventory_state_drift`. FLT-10 ✅ kèm ghi chú (bằng chứng `exec-af88…` + unit test, Nguyên đồng ý). OPS-07: dừng timer + agent → cleanup `failed` + `manual_recovery_cmd` gỡ tay đúng handle; phát hiện **L17** (nhãn `wazuh_http_200`). OPS-12: restart giữa TTL, cleanup đúng hạn. Config scratch đã trả `rev-1`, poll 2 s |
