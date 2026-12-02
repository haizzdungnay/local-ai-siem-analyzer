# Lab run 2026-12-01 — noise/benign (development)

Mục đích: đo dương giả của playbook/tín hiệu trên hoạt động quản trị hợp lệ. **Nhãn: development.**
Kịch bản và kỳ vọng do Nguyên + Claude soạn (cũng là người viết regex), nên bộ này KHÔNG phải held-out
và KHÔNG phải ca benign độc lập theo #27; được dùng để sửa playbook. Held-out do Dương soạn và gán nhãn
riêng sau khi freeze manifest.

Quy tắc (như `lab-run-2026-11-25.md`):
- Cột **Kỳ vọng** ghi trước khi chạy; không sửa sau khi thấy kết quả (đính chính ghi thêm, có giờ).
- Ghi **giờ victim** (`date +%T`) ngay trước mỗi kịch bản; cách nhau ≥ 1 phút.
- Không ghi IP/hostname/mật khẩu thật. Placeholder: `<VICTIM_IP>`, `<KALI_IP>`, `<DESKTOP_IP>`, `<SIEM>`, `<user_thuong>`.
- Code dùng khi chạy dashboard: nhánh `claude/contradiction-nearest-20261130` (trên `fcd79d7`), ghi SHA vào mục 3.
- "Đạt" của ca benign = nhánh dashboard **không** ở medium/high/critical, hoặc ở B2 nhưng đúng là thiết kế
  "cần xác minh" (ghi rõ là dương giả có chủ đích, tính riêng).

## 0. Chuẩn bị

P0 — giờ bắt đầu: 12:47:17 (giờ victim) · kết thúc: ~13:51:30 (alert cuối 5502 13:51:19; người chạy không dán `date` cuối N10)

| # | Việc | Kết quả |
|---|---|---|
| P1 | Indexer `:9200` trả 401 từ máy bàn | ĐẠT (401) |
| P2 | Đồng hồ victim/Kali/SIEM/desktop lệch ≤ 2 s | ĐẠT: `NTPSynchronized=yes` victim (Asia/Ho_Chi_Minh), SIEM (Etc/UTC), Kali (America/New_York; ban đầu `no`, sửa `set-ntp true` 12:46). So `date` gõ tay không đo được lệch (2 lệnh cách ~23 s) → dùng trạng thái NTP. |
| P3 | FIM victim còn report_changes (sudoers.d/systemd/cron.d/crontab), nodiff shadow; khối journald vẫn comment | ĐẠT: dòng 151 report_changes, 152–156 nodiff shadow/gshadow/opasswd, journald trong comment (dòng 194) |
| P4 | `agent_control -l`: 001 Active, 002 Active; `remoted.state` `recv_bytes` tăng sau 10 s | 001 Active, `tcp_sessions=1`, `recv_bytes` +318 B/10 s (keepalive, `evt_count` đứng) → ĐẠT. 002 (Windows) Disconnected → ngoài phạm vi buổi này (N0–N10 chỉ dùng victim Linux + trình duyệt desktop); chưa rõ nguyên nhân. Trước P0 (~12:00) SIEM vừa bật, victim tắt → 001/002 Disconnected, tcpdump 1514 không SYN: bình thường. |
| P5 | `/etc/sudoers.d/99-claude-lab` còn không (`trnguyn` NOPASSWD ALL → không có ca sudo gõ sai) | Còn (0440 root, 28/07) → không có ca sudo gõ sai |

Lệnh kiểm agent (SIEM, Wazuh chạy trong Docker; `agent_control` và file state nằm trong container):

```bash
M=$(sudo docker ps --format '{{.Names}}' | grep -m1 manager)
sudo docker exec "$M" /var/ossec/bin/agent_control -l
sudo docker exec "$M" grep -E 'tcp_sessions|evt_count|recv_bytes|discarded' /var/ossec/var/run/wazuh-remoted.state
```

## 1. Kịch bản

| # | Máy | Thao tác | Alert kỳ vọng | Nhánh kỳ vọng (dashboard) | Đánh giá benign | Giờ | Thực tế |
|---|---|---|---|---|---|---|---|
| N0 | — | Để yên 10 phút sau P0 (nền) | 550 CUPS `/etc/cups/subscriptions.conf` nếu trùng chu kỳ ~58', 5501/5502 cron | 550 → B_unknown | đạt nếu không medium+ | 12:47:17–12:57:17 | ĐẠT: 0 alert agent 001. Đối chứng dương (12:35–12:47): 5402 12:38:12.399 (`COMMAND=/usr/bin/grep … ossec.conf`, lệnh kiểm P3) + 5501/5502 cùng 12:38:12.443 → đường thu log và múi giờ Dashboard đúng (giờ full_log = giờ alert, trễ < 1 s). Không có 550 CUPS trong 10' (chu kỳ ~58' không trùng). |
| N1 | victim | `sudo apt update` | 5402 `COMMAND=/usr/bin/apt update` | B_unknown (không tín hiệu) | đạt | 13:03:04 | 5402 13:03:06.180 (`COMMAND=/usr/bin/apt update`) → 5501 13:03:06.223 → 5502 13:03:22.271. Không tín hiệu → B_unknown (chờ xác nhận dashboard). 270 gói chờ nâng cấp. |
| N2 | victim | `sudo apt install --reinstall -y passwd` (gói có `/usr/bin/passwd` SUID) | 5402; có thể 550 `/usr/bin/passwd` (inode/mtime, quyền giữ rwsr) và/hoặc alert dpkg (2902/2904?) | 550 → B_unknown (S_suid_sgid_added = không vì quyền không đổi) | đạt; kiểm regex SUID trên cập nhật gói thật | 13:04:48 | Terminal: `/usr/bin/passwd` inode 1442637 → 1445059; quyền `rwsr-xr-x`, mtime 1707224063 (mtime gói), size giữ nguyên. Alert: 5402 13:04:50.349 (`apt install --reinstall -y passwd`) → 5501 .391 → loạt FIM 13:04:51.8–53.2 (~1,4 s): 554 rồi 553 cho file tạm `*.dpkg-new`/`*.dpkg-tmp` trong /usr/bin và conffile `/etc/pam.d/*.dpkg-new`, `/etc/default/useradd.dpkg-new`; 550 cho mọi binary của gói (/usr/bin chage, chfn, chsh, expiry, gpasswd, passwd; /usr/sbin useradd, usermod, userdel, groupadd/mod/del, chpasswd, chgpasswd, newusers, pwck, grpck, vipw, cppw, pwconv… ) với `Changed attributes: inode` (symlink vigr/cpgr: inode,mtime); 2904 ×2 + 2902 passwd, 2904 + 2902 man-db (trigger) 13:04:52.3; 5502 13:04:56.355. Không có `Permissions changed` → S_suid_sgid_added = không; không path nào khớp S_critical_path → dự kiến toàn B_unknown. Ước lượng ~55 alert FIM cho 1 gói (số chính xác lấy từ job dashboard). Trả lời câu hỏi N2: CẢ HAI — 550 (inode) cho đường dẫn đích + cặp 554/553 cho file tạm; conffile không đổi thì dpkg xóa `.dpkg-new`, không có 550 trên `/etc/pam.d/*`. |
| N3 | victim | `sudo -i`, `whoami`, `exit` | 5402 `COMMAND=/bin/bash` (+5501/5502) | 5402 → **B2 medium** (S_root_shell) | dương giả có chủ đích | 13:12:44 | Terminal: `sudo -i` → `whoami`=root → `exit`. Alert: 5402 13:12:44.887 `PWD=/root ; USER=root ; COMMAND=/bin/bash` (sudo -i ghi PWD sau khi chuyển về home của root) → 5501 `pam_unix(sudo-i:session)` .931 → 5502 13:12:58.905. `COMMAND=/bin/bash` khớp S_root_shell → B2 medium (dương giả có chủ đích, như kỳ vọng). Service PAM `sudo-i` (khác `sudo`) là dấu hiệu phân biệt `sudo -i` với `sudo bash`. |
| N4 | victim | `sudo visudo -f /etc/sudoers.d/20-svc-restart` thêm `<user_thuong> ALL=(root) NOPASSWD: /usr/bin/systemctl restart apache2`; ≥1' sau sửa thêm `, /usr/bin/systemctl reload apache2` | 554 rồi 550 (diff `>` có NOPASSWD) | 550 → **B2 medium** (S_critical_path + S_suspicious_diff_content) | dương giả: regex NOPASSWD không phân biệt lệnh hẹp với `ALL` | N4a 13:14:45; N4b 13:18:25 | N4a: `visudo -cf /tmp/20-svc-restart` parsed OK → `install -m 0440` vào sudoers.d. N4b lần 1 (13:15:57) `visudo -f` lỗi cú pháp `2:58` (phần nối thêm bị xuống dòng/dán lệnh vào editor) → chọn `x` (không lưu); file giữ nội dung N4a, sudo OK. N4b làm lại 13:18:25 bằng `visudo -cf` file tạm rồi `cp` đè (giữ inode 1836505, 0440, 99 B): 1 dòng `restart apache2, reload apache2`. Kỳ vọng bổ sung (ghi 13:19, trước khi xem Discover): các 5402 có COMMAND chứa `visudo` hoặc `/etc/sudoers` (kể cả `cat` chỉ đọc) khớp S_security_change → B2 medium. Alert N4a: 554 `/etc/sudoers.d/20-svc-restart` 13:14:45.371 (không nội dung) ĐẾN TRƯỚC 5402 `visudo -cf /tmp/…` .035 và 5402 `install -m 0440 … /etc/sudoers.d/20-svc-restart` 13:14:47.040 (full_log 13:14:45) → FIM realtime nhanh hơn đường auth.log ~1,7 s; timeline phải dùng giờ full_log. Lần lỗi: 5402 `visudo -f /etc/sudoers.d/20-svc-restart` 13:15:59.077; visudo soạn bản tạm NGAY TRONG thư mục: 554 `20-svc-restart.tmp` 13:15:57.307 → 550 `.tmp` 13:16:13.051 (size 64→122, nội dung đang soạn) → 553 `.tmp` 13:17:45.857 khi chọn `x`. Không lưu gì nhưng để lại 3 alert FIM; `.tmp` khớp S_critical_path (`sudoers\.d/[^/]+`) → 550 B2. Kiểm sau lỗi: 5402 `cat /etc/sudoers.d/20-svc-restart` + `true` 13:17:53. N4b: 5402 `visudo -cf /tmp/…` 13:18:25.400 → 550 `/etc/sudoers.d/20-svc-restart` .443 (size 64→99, mtime, hash; KHÔNG inode — `cp` ghi tại chỗ) → 5402 `cp /tmp/… /etc/sudoers.d/…` 13:18:27.253 → `cat` + `true` 13:18:31. Đếm 5402 trong N3–N4 (13:12:30–13:19:30): 10; khớp tín hiệu → B2: 8 (`/bin/bash` S_root_shell; `visudo -cf` ×2, `install`, `visudo -f`, `cp`, `cat` ×2 S_security_change); không khớp: `true` ×2. Toàn bộ 8 là benign. Diff `.tmp` (13:16:13): `1a2 > sudo cat /etc/sudoers.d/20-svc-restart; sudo -l | tail -3` → nguyên nhân lỗi `2:58` thật là dòng lệnh shell bị dán vào editor (phần `, reload` chưa hề được thêm); dòng `>` không có NOPASSWD → chỉ S_critical_path → B2. Bản nháp bị hủy vẫn được report_changes lưu lại. Diff N4b (13:18:25): `1c1 < …NOPASSWD: …restart apache2 --- > …NOPASSWD: …restart apache2, …reload apache2` → S_suspicious_diff_content khớp do `NOPASSWD` (phần `ALL\s*=\s*\(ALL` không khớp vì `ALL=(root)`) + S_critical_path → B2 medium — CÙNG mức với ca tấn công thật 25/11 #9 (`NOPASSWD: ALL`). Tín hiệu không tách quyền hẹp khỏi quyền toàn phần. |
| N5 | victim | tạo `/etc/cron.d/lab-backup`: `0 2 * * * root /usr/bin/tar czf /var/backups/lab-etc.tgz /etc`; ≥1' sau đổi giờ thành `30 2` | 554 rồi 550 (diff đổi giờ) | 550 → **B2 medium** (S_critical_path), diff không khớp | dương giả có chủ đích | N5a 13:24:30; N5b 13:26:00 | Terminal: `install -m 0644` tạo `/etc/cron.d/lab-backup` (`0 2 * * * root /usr/bin/tar czf /var/backups/lab-etc.tgz /etc`); N5b `cp` đè, nội dung `30 2 …`. Alert: 554 `/etc/cron.d/lab-backup` 13:24:30.783 → 5402 `install -m 0644 … /etc/cron.d/lab-backup` 13:24:31.717 (+5501/5502); 550 `/etc/cron.d/lab-backup` 13:26:01.020 (size 62→63, mtime, hash; không inode — `cp` ghi tại chỗ) → 5402 `cp /tmp/lab-backup2 /etc/cron.d/lab-backup` 13:26:01.827. 550 khớp S_critical_path (`cron\.d/[^/]+`) → B2 medium (dương giả có chủ đích); diff `0 2`→`30 2` không khớp S_suspicious_diff_content (chưa xem field diff). 5402 không khớp tín hiệu (COMMAND không chứa sudoers/useradd…) → B_unknown. |
| N6 | victim | `sudo useradd -r -s /usr/sbin/nologin svc-lab`; ≥1' sau `sudo userdel svc-lab` | 5902 (+5901 group), 550 `/etc/passwd`,`/etc/group`,`/etc/shadow`(nodiff); khi xóa: rule xóa user/group (ghi id thực tế) | 5902/5901 → B_unknown; 550 → **B2 medium** (S_critical_path) | dương giả: provisioning hợp lệ đẩy 550 lên B2 | N6a 13:28:25; N6b 13:29:46 | N6a: FIM đến TRƯỚC log (13:28:25.096–.190): 554/553 `/etc/group.lock`, `/etc/gshadow.lock` (và lock passwd/shadow ngoài khung chụp); 550 `/etc/group`, `/etc/gshadow`, `/etc/passwd`, `/etc/shadow` (size, **inode**, mtime, hash — ghi file mới rồi đổi tên) và 550 bản sao `/etc/group-`, `/etc/gshadow-`, `/etc/passwd-`, `/etc/shadow-` (size, mtime, hash; không inode). `/etc/shadow` nodiff vẫn có 550 kèm hash, chỉ không có diff. Sau đó 5402 `useradd -r -s /usr/sbin/nologin svc-lab` 13:28:26.012 → 5901 `new group: name=svc-lab, GID=999` .015 → 5902 `new user: name=svc-lab, UID=999, GID=999, home=/home/svc-lab, shell=/usr/sbin/nologin, from=/dev/pts/1` .018 (sudo TTY=pts/0, useradd thấy pts/1 do use_pty) → 5502. N6b: cùng mẫu FIM 13:29:46.53–.63 → 5402 `userdel svc-lab` 13:29:48.115 → 5903 `Group (or user) deleted` `delete user 'svc-lab'` .117 (chỉ thấy 1 dòng 5903; userdel cũng xóa group svc-lab — cần kiểm có dòng thứ hai). Tín hiệu: 550 trên `/etc/passwd|shadow|group|gshadow` khớp S_critical_path → B2 (4 file/lần); bản `-` không khớp (regex neo `$`) → B_unknown; 5402 `useradd` khớp S_security_change (`\buseradd\b`) → B2, nhưng `userdel` KHÔNG có trong regex → B_unknown (không nhất quán: tạo user bị gắn cờ, xóa user thì không); 5901/5902/5903 không có tín hiệu → B_unknown. |
| N7 | desktop | SSH `<user_thuong>@<VICTIM_IP>` gõ sai mật khẩu 1 lần rồi đúng, `exit` | 5503 (sshd) + 5760, rồi 5715 + 5501, 5502 | 5760 → B_unknown; 5503 → B_unknown (không B0: không su/sudo); 5715 → B_unknown | đạt | N7-pre ~13:35:46; N7 trước 13:37:05 | N7-pre (ngoài dự kiến): lệnh `ssh` thường vào thẳng không hỏi mật khẩu — desktop có khóa trong `authorized_keys` của `trnguyn`. 5715 13:35:48.567 `Accepted publickey for trnguyn from <DESKTOP_IP> … ssh2: ED25519 SHA256:<fingerprint>` (sshd[5952]) → 5501 .607 → 5502 13:36:28.634. N7 chạy lại với `-o PubkeyAuthentication=no -o PreferredAuthentications=password` (sshd[6061]): 5503 13:36:44.664 `pam_unix(sshd:auth) … tty=ssh ruser= rhost=<DESKTOP_IP> user=trnguyn` → 5760 13:36:46.602 `Failed password` → 5715 13:36:57 `Accepted password` (.625) → 5501 .666 → 5502 13:37:20.683. ĐẠT kỳ vọng. Tín hiệu: 5503 S_remote_sshd = có, S_local_su_sudo = không → không B0; 5715 S_password_method = có ở N7, không ở N7-pre (publickey), không nhánh nào chọn chỉ bằng tín hiệu này → B_unknown. Ghi chú rủi ro lab: khóa desktop → `trnguyn` (không mật khẩu) + `99-claude-lab` NOPASSWD ALL ⇒ chiếm desktop = root victim; log của kẻ dùng khóa giống hệt người chạy (5715 publickey cùng nguồn). |
| N8 | desktop (trình duyệt) | mở DVWA, đăng nhập sai 1 lần bằng tay rồi đúng; mở 1 trang không tồn tại | 0–1 alert web (31101 nếu 404 bị bắt); KHÔNG 100121 | 31101 → B_unknown | đạt nếu không 100121 | ~13:4x | Tài khoản mặc định DVWA (đăng nhập sai 1 lần rồi đúng): KHÔNG có alert nào cho các POST `login.php` (không 100121, không 31101). 404: 31101 13:45:01.217 `"GET /DVWA/khong-ton-tai.php HTTP/1.1" 404 493` UA Chrome/Windows từ <DESKTOP_IP> → B_unknown. ĐẠT. Hệ quả: đăng nhập thành công bằng mật khẩu mặc định ngay lần đầu (T1078.001) không để lại alert nào. |
| N9 | victim | dọn: `sudo rm /etc/sudoers.d/20-svc-restart /etc/cron.d/lab-backup` | 553 ×2 | 553 → B_unknown | đạt | ~13:46:27 | 553 `/etc/cron.d/lab-backup` 13:46:27.804, 553 `/etc/sudoers.d/20-svc-restart` .846 → 5402 `rm /etc/sudoers.d/20-svc-restart /etc/cron.d/lab-backup` 13:46:29.296 (full_log 13:46:27) → `true` 13:46:35. 553 → B_unknown (ĐẠT); 5402 `rm …/etc/sudoers…` khớp S_security_change → B2 (dương giả cùng loại N4). |
| N10 | victim | `sudo systemctl restart wazuh-agent` (bảo trì; chạy CUỐI) | 506 rồi 503 | B_unknown | đạt; ghi khoảng mất log | ~13:51:09 | 5402 `systemctl restart wazuh-agent` 13:51:09.706 → 506 `Agent stopped` 13:51:10.074 → 503 `Agent started` 13:51:11.343 (agent ngừng ~1,3 s) → 5502 13:51:19.411. NGOÀI DỰ KIẾN: 510 ×2 13:51:12.976/.997 rootcheck `Trojaned version of file '/bin/diff'` và `'/usr/bin/diff'` (signature Generic `bash|^/bin/sh|file\.h|proc\.h|/dev/[^n]|^/bin/.*sh`) — rootcheck chạy lại khi agent khởi động; dương giả đã biết của chữ ký trojan chung với GNU diffutils (`/bin` là symlink của `/usr/bin` nên một file báo hai lần). Playbook 510 có B3_known_rootcheck_false_positive nhưng không có tín hiệu → B_unknown. 506/503 → B_unknown (ĐẠT). |

Câu hỏi ghi dự đoán trước khi chạy (người chạy không ghi dự đoán buổi này; chỉ có kỳ vọng của Claude trong bảng):
- N2: dpkg thay file bằng ghi file mới rồi đổi tên → FIM thấy 550 (inode đổi) hay cặp 553+554? `perm_after` có giữ `rwsr-xr-x`? → __________
- N3: một admin dùng `sudo -i` mỗi ngày → B2 mỗi ngày. Có nên hạ thành tín hiệu phụ khi `srcuser` thuộc nhóm admin và có tty? → __________
- N6: `/etc/shadow` nodiff → 550 không có diff; có hash đổi không? → __________

### Nhật ký buổi (Claude ghi theo output người chạy dán vào chat)

## 2. Ngoài kịch bản

- Sau buổi (15:50) — agent 002 (Windows): `WazuhSvc` chạy, `ossec.conf` trỏ đúng SIEM:1514, `Test-NetConnection` True; log agent `INFO: (4102): Connected to the server` lúc 15:01:26 → `agent_control -l` 15:53: 002 **Active**. Disconnected lúc P4 là do agent chưa kết nối trước ~15:01 (nghi VM chưa bật/resume; chưa kiểm `LastBootUpTime`), không phải lỗi agent. Agent Windows ghi `ERROR: Could not EvtFormatMessage() … (15027)` / `Could not get message for (Application)` (15:04, 15:10): thiếu template message của provider → event kênh Application gửi lên không có mô tả định dạng; giới hạn telemetry Windows cùng với Sysmon chưa xác nhận.
- Sau buổi (14:50–14:53) — **gỡ `/etc/sudoers.d/99-claude-lab`** (runner Security Tests SSH vào Kali, không cần sudo trên victim). Kiểm trước: `trnguyn` thuộc nhóm `sudo` (27), `/etc/sudoers` dòng 50 `%sudo ALL=(ALL:ALL) ALL`, dòng 47 `%admin ALL=(ALL) ALL`; `trnguyn` còn thuộc nhóm `lxd` (135) — đường leo thang root không qua sudo, chưa xử lý.
  Alert: 5402 `grep … /etc/sudoers` 14:50:25 (pts/0, không hỏi mật khẩu) → 5402 `rm /etc/sudoers.d/99-claude-lab` 14:52:01 (pts/0) + 553 `/etc/sudoers.d/99-claude-lab` 14:52:01.673 → 5503 `pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/1 ruser=trnguyn … user=trnguyn` 14:53:23 (gõ sai 1 lần) → 5402 `rm …99-claude-lab` 14:53:27 (pts/1, file đã không còn) → `sudo -k; sudo -v` thành công (không sinh alert).
  Điều tra "ai xóa lúc nào": file bị xóa lúc 14:52:01 bởi lệnh sudo trên pts/0 (người chạy đã chạy lệnh xóa trước bước mở shell dự phòng). **Không có 5402 `COMMAND=/bin/bash`** trong 14:49–14:55 → shell root dự phòng (`sudo -i`) thực tế không được mở. Bài học: xác minh bước an toàn bằng log, không chỉ bằng lời xác nhận.
  Ca sudo gõ sai đầu tiên sau khi bỏ NOPASSWD: chỉ 5503 (một lần sai rồi đúng không sinh 5401); `logname=` trống; `sudo -v` không sinh 5402.

- 13:03:11 — CUPS: 554 + 553 `/etc/cups/subscriptions.conf.N`, 550 `subscriptions.conf.O` (size,inode,mtime,hash) và 550 `subscriptions.conf` (inode,mtime,hash). mtime cũ 1796101470 → mới 1796104991 = 3521 s ≈ 58,7' → đúng chu kỳ ~58' (25/11), trùng giờ N1 do ngẫu nhiên, không do apt. Lần này có thêm file `.N` (khác 25/11).
- 13:05:22 — 5501 `pkexec: pam_unix(polkit-1:session): session opened for user root by (uid=1000)` — không thuộc kịch bản; nghi update-notifier/PackageKit GUI sau `apt update` (270 gói). Cần xác minh tiến trình nếu dùng làm ca 5501.
- 13:08:10 — 5402/5501/5502 `grep -nE '<directories|<frequency' ossec.conf` (lệnh kiểm cấu hình FIM, không thuộc kịch bản).
- Cấu hình FIM victim (13:08): dòng 105 `realtime="yes"` cho `/etc,/usr/bin,/usr/sbin`; dòng 106 `/bin,/sbin,/boot` quét định kỳ (`frequency` 43200).

## 3. Dashboard trên cửa sổ noise

Chạy sau buổi: `qwen2.5:7b`, cửa sổ P0 → kết thúc. Ghi job id, SHA code, số alert, nhánh từng nhóm, overclaim/contradiction.

Dashboard trên máy bàn (Claude thao tác qua trình duyệt, 13:57–14:05). SHA code chưa xác nhận được qua API (không có endpoint version);
job có `metrics.window_analysis`/`context_budget` của #37 → server đang chạy code có `fcd79d7`. Cấu hình chung: `qwen2.5:7b`, temperature 0,
top_p 1, max_tokens 2048, `num_ctx` 16384 (VRAM 16 GB), tiếng Việt, không gửi thông báo, tắt chuỗi tấn công. Ollama 0.40.19.

| Job | Cửa sổ | Alert / nhóm / rule | Kết quả |
|---|---|---|---|
| #286 | 12:47–13:52 (cả buổi) | 174 / 95 / 18, max level 8 | **failed** sau ~26 s: `RuntimeError: Ollama window request failed (HTTP 400)` |
| #287 | 13:10–13:52 | 100 / 34 | **failed**, cùng lỗi, ~12 s |
| #288 | 13:30–13:52 (N7–N10) | 24 / 12 / 11, max level 7 | **partial** (warning `rag_context_incomplete`); ước lượng 8382 vs `prompt_eval_count` 8269, `within_estimate` |

**Nguyên nhân gốc #286/#287 (đã tái hiện trực tiếp với Ollama):**
1. Ollama 0.40.19 với `truncate=false` và prompt dài hơn `num_ctx` trả HTTP 400 kèm chuỗi lỗi thuần
   (`the prompt is longer than the context length currently available to the model; …`). `_ollama_window_chat` chỉ nhận lỗi
   JSON `type: exceed_context_size_error` → ném RuntimeError chung → job `failed` thay vì `partial`/rút gọn.
   Đã loại trừ: cờ `think`/`truncate`/`shift` (cả 5 biến thể đều 200 với prompt ngắn); model nạp sẵn với ctx nhỏ (Ollama nạp lại 2048 → 8192 khi đổi `num_ctx`).
2. Pre-flight `utf8_bytes_div3_v1` đánh giá thấp văn bản FIM: tokenizer Qwen2 tách từng chữ số. Đo `prompt_eval_count`:
   20 dòng full_log 550 (hash md5/sha1/sha256, inode, mtime) 12.700 byte → 8.089 token (ước 4.234, thấp 1,91×);
   20 dòng sudo/PAM 3.660 byte → 1.289 token (ước 1.220, 1,06×). Cửa sổ hôm nay có ~90 alert FIM (N2, N6) nên vượt 16k thật dù ước lượng nói vừa.
   Ước lượng hiệu chỉnh (ký tự trong chuỗi hex ≥ 16 = 1 token, chữ số = 1 token, còn lại byte/3): 8.620 và 1.380 (≈1,07× cả hai).
   Sửa ở nhánh `claude/ollama-context-estimate-20261201` (Refs #34).
   Hệ quả lịch sử: job trước #37 (≤ #285) gửi không có `truncate=false`, nên Ollama có thể đã cắt input im lặng với cửa sổ nhiều FIM — cần lưu ý khi đọc lại #281–#285.

**Job #288 (cửa sổ toàn benign N7–N10):**
- Nhánh code: 5402 → `B2_unusual_sudo_command_or_context` (medium; trong cửa sổ có `rm …/etc/sudoers.d/…`); 11 nhóm còn lại B_unknown (510, 553 ×2, 5503, 5760, 31101, 5501, 5502, 5715, 506, 503). `priority_hypotheses` = 0. Khớp kỳ vọng.
- LLM: **severity medium, confidence 75** cho cửa sổ không có hoạt động độc hại. Summary: "nhiều sự kiện đáng ngờ … xóa file … có thể là dấu hiệu
  của hoạt động không mong muốn … 5 lần thất bại trong việc đăng nhập, trong đó có 2 lần thành công sau khi thất bại … dấu hiệu tấn công brute-force hoặc nâng cao đặc quyền".
  Sai sự thật: chỉ có 1 lần gõ sai mật khẩu SSH (5503 và 5760 là hai alert của cùng một lần thử); 2 lần thành công là 1 publickey + 1 password, không phải "sau khi thất bại" cả hai.
  MITRE: T1070.004, **T1485 (Data Destruction)** cho bước dọn dẹp `rm`, T1110.001 cho một lần gõ nhầm, T1021.004. 510 rootcheck không được nhắc.
  (Đính chính 14:12: T1070.004 + T1485 là nhãn MITRE tĩnh Wazuh gắn sẵn cho rule 553 — model chép nhãn rule, không tự suy ra; cùng loại lỗi nhãn tĩnh như CUPS T1565.001 ngày 25/11.)
- `overclaim_check` clean, `contradiction_check` clean — cả hai không bắt được vì câu đã rào "có thể"; bộ kiểm không đo khuếch đại mức độ.
- Trả lời câu hỏi trước job: model **khuếch đại** — vừa theo nhánh B2 của code, vừa tự đếm trùng 5503+5760 thành nhiều lần thất bại và lặp lại nhãn MITRE tĩnh của 553 cho thao tác dọn dẹp.

**Job #289 — chạy lại cả cửa sổ trên nhánh sửa (`e96bad4`, 14:10):** 174 alert / 95 nhóm → **partial** (warnings `Prompt coverage bị rút gọn`, `rag_context_incomplete`).
- Pre-flight v2: ước 15.757 token, `prompt_eval_count` 13.652 (dư 1,15×, `within_estimate`, không 400). Bỏ **76/95 nhóm** (`dropped_groups_for_budget`), gửi 19 nhóm = **33/174 alert** đại diện; `num_predict` còn 627 (eval 555).
- Nhánh code: 550 → B2 ×7, 5402 → B2; 5901, 5902, 553 ×3, 510, các 550 khác → B_unknown; `priority_hypotheses` = 0. Các nhóm 2902/2904 (dpkg — bằng chứng giải thích loạt FIM của N2 là cập nhật gói) và 5503/5760/5715 bị bỏ khỏi prompt.
- LLM: **medium / 75**; summary có chừng mực hơn #288 ("không có bằng chứng rõ ràng về việc hệ thống bị xâm nhập, nhưng cần được theo dõi chặt chẽ"), xoay quanh N6 (tạo user/group, checksum `/etc/passwd|shadow|group|gshadow`). MITRE: T1136, T1565.001, T1070.004, T1485 (nhãn tĩnh 550/553). overclaim/contradiction clean.
- Phát hiện: khi rút gọn, pre-flight giữ nhóm có nhánh B2 và nhóm FIM nhưng bỏ ngữ cảnh benign (dpkg 2902/2904) → prompt nghiêng về nghi ngờ. Đề xuất cho #34: giữ nhóm "bối cảnh giải thích" (dpkg, 5501/5502 cùng phiên) hoặc gộp FIM theo thư mục/gói trước khi cắt; bỏ hash khỏi mẫu nhóm FIM trong prompt (hash tốn ~60% token, LLM không dùng được).

**Job #290–#291 — chạy lại trên `main` sau khi merge (02/12 19:14–19:26, code `4305942`, gồm #41/#39/#38/#42):**
- #290: SIEM đang tắt sau khi nghỉ → `IndexerSearchError: Indexer request: ConnectTimeout` sau 21 s (`timings_ms.indexer` 21.056) → job **failed**, 0 kết quả, hàng job hiện "Batch failed"; active-ips cùng lúc hiện `-- Lỗi tải danh sách IP --`. Lỗi nguồn thật không bị hiện như "không có alert".
- #291 (SIEM đã bật lại): 174 alert / 95 nhóm → partial; ước 15.757 / thực 13.652 token; 19 nhóm gửi (33 alert); 550 → B2 ×7, 5402 → B2, còn lại B_unknown; **không có B0** (dòng NOPASSWD hẹp vẫn B2); `priority_hypotheses` = 0; LLM medium/75; warnings thêm `rag_latency_budget_exceeded` (RAG nguội sau khi khởi động lại).
- So với #289: số nhóm B2 **không đổi**. Playbook chấm theo nhóm (`rule.id`): #41 bỏ được dương giả ở mức lệnh (`cat`, `visudo -c`) nhưng nhóm 5402 của cửa sổ này còn lệnh ghi thật (`sudo -i`, `install`, `cp`, `rm`, `useradd`) nên nhóm vẫn B2 đúng thiết kế. Cải thiện của #41 chỉ thấy ở cửa sổ toàn lệnh đọc — giới hạn của gom theo nhóm.
- Văn bản model đổi giọng dù prompt gần như giống (cùng số token, khác câu hỏi tín hiệu): #289 "không có bằng chứng rõ ràng về việc hệ thống bị xâm nhập", #291 "có thể liên quan đến … cố gắng leo quyền hoặc cài đặt persistence"; overclaim/contradiction đều clean vì câu đã rào "có thể". Bằng chứng thứ hai cho đề xuất kiểm khuếch đại (backlog §4.5).

## 4. Tổng kết dương giả

Theo nhánh regex; đã đối chiếu với job #289 (550 → B2 ×7, 5402 → B2). "B2" = `select_if` khớp → medium.

| Nguồn | Hoạt động benign | Tín hiệu khớp | Nhận xét |
|---|---|---|---|
| 5402 | `sudo -i` (N3) | S_root_shell | Không tách `sudo -i` (PAM `sudo-i`) khỏi `sudo bash` |
| 5402 | `visudo -cf` ×2, `install`, `visudo -f`, `cp`, `cat` ×2 (N4), `rm` (N9) | S_security_change | Khớp chuỗi `/etc/sudoers`/`visudo` bất kể đọc/kiểm/ghi; admin cẩn thận bị cờ nhiều hơn |
| 5402 | `useradd` (N6) | S_security_change | `userdel`, `groupadd`, `passwd <user>` không có trong regex → không nhất quán |
| 550 | sudoers.d NOPASSWD lệnh hẹp (N4b) | S_critical_path + S_suspicious_diff_content | Cùng mức B2 với `NOPASSWD: ALL` (25/11 #9) — tín hiệu không tách quyền toàn phần |
| 550 | `.tmp` của visudo bị hủy (N4) | S_critical_path | Bản nháp hủy vẫn lên B2 |
| 550 | cron.d tạo/sửa (N5) | S_critical_path | Có chủ đích |
| 550 | `/etc/passwd|shadow|group|gshadow` khi useradd/userdel (N6) | S_critical_path | 4 file/lần; bản `-` không khớp |
| 550 | ~20 binary gói `passwd` khi reinstall (N2) | — | ĐẠT: inode đổi, không `Permissions changed` → B_unknown; ~55 alert FIM cho 1 gói |
| 510 | rootcheck `/bin/diff`, `/usr/bin/diff` sau restart agent (N10) | — | B_unknown; có nhánh B3_known_rootcheck_false_positive nhưng không tín hiệu |

Đạt (không medium+): N0, N1, N2, N7, N8, 553/554/503/506/5501/5502/5715/5760/5503/5901/5902/5903/31101/2902/2904.

Backlog đề xuất (development, không sửa giữa buổi):
1. 5402 `S_security_change`: tách lệnh chỉ đọc/kiểm (`cat`, `visudo -c`, `ls`, `grep`) khỏi lệnh ghi; thêm `userdel`, `groupadd/del`, `passwd <user>`, `chpasswd`; cân nhắc service PAM `sudo-i` cho `S_root_shell`.
2. 550 `S_suspicious_diff_content`: tín hiệu riêng cho quyền toàn phần (`NOPASSWD:\s*ALL\b`, `=\s*\(ALL(:ALL)?\)\s*(NOPASSWD:\s*)?ALL\b`) → nhánh high; NOPASSWD theo lệnh giữ medium.
3. 550 B3_package_update: tín hiệu cửa sổ "2902/2904 cùng agent ±N s"; xác minh bằng `dpkg --verify <gói>` (hash so với `md5sums`) ở #14 — inode-only (reinstall) khác hash đổi (upgrade/trojan).
4. 510: tín hiệu rootcheck chữ ký `Generic` trên binary thuộc gói (diffutils) → B3; xác minh `dpkg -S` + `dpkg --verify`.
5. LLM cửa sổ: model đếm trùng 5503+5760 (cùng một lần thử) và chép nhãn MITRE tĩnh của 553 (T1485) cho dọn dẹp; cân nhắc chú giải "5503 và 5760 cùng PID/srcip trong vài giây = một lần thử" trong legend và kiểm "khuếch đại severity khi mọi nhánh là B_unknown/B2".
6. Điểm mù: đăng nhập DVWA thành công bằng tài khoản mặc định ngay lần đầu không sinh alert (T1078.001).
7. Pre-flight #34: khi rút gọn đã bỏ 2902/2904 (ngữ cảnh benign) nhưng giữ FIM B2; bỏ hash khỏi mẫu FIM trong prompt, gộp FIM theo gói/thư mục.
8. Lab (cập nhật 16:16): agent 002 Windows — Active từ 15:01 (VM chưa chạy lúc P4). `99-claude-lab` đã gỡ 14:52 (sudo hỏi mật khẩu); còn khóa SSH desktop không mật khẩu và `trnguyn` thuộc nhóm `lxd`. Câu hỏi 5903: `userdel` ghi thêm `removed group …` và `groupdel` ghi `group '…' removed` nhưng ruleset stock 4.9 không có rule (logtest: decoder `open-userdel`/`groupdel`, không Phase 3) → thêm rule 100130 (PR #42), đã deploy và kiểm end-to-end.
