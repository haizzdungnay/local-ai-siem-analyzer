# Runbook R4.2 (`#22`) — Block IP Tạm Thời qua Wazuh Active Response

> **Trạng thái mặc định an toàn:** `remediation.enabled: false`, `remediation.execution_mode: "fake_dry_run"`, `operator_auth.enabled: false`, bind loopback `127.0.0.1`.
>
> **Phạm vi duy nhất:** chỉ hỗ trợ action `block_source_ip_temporary` (TTL mặc định `300s`, khoảng `60..600s`) trên **một** victim Linux lab được khai báo rõ trong `remediation.allowed_live_agent_ids`. Tuyệt đối không mở khóa tài khoản, cô lập host, khởi động lại dịch vụ hay sửa file.

---

## 1. Phân biệt Containment vs. Xử lý sạch xâm nhập

- **Containment tạm thời (`effect_verified=true`, `containment_only=true`):** rule firewall trên victim Linux đã được kiểm chứng đang DROP lưu lượng từ `source_ip` trong thời gian TTL và đường quản trị (`admin_reachable=true`) vẫn thông.
- **Chưa chứng minh xử lý sạch xâm nhập (`eradication_not_proven=true`):** chặn tạm một IP nguồn **không** đồng nghĩa attacker chưa để lại persistence, tài khoản mới, SUID/cron hay khóa SSH trên victim. Operator vẫn phải kiểm tra điều tra sau sự cố.
- **HTTP 200 từ Wazuh Manager API (`PUT /active-response`):** chỉ là `dispatch.outcome = "accepted"`, **không bao giờ** được báo cáo là `effect_verified` hay `cleanup` thành công.
- **Giao thức Active Response nội bộ (`4.9.x` đã kiểm chứng live):** cả lệnh thêm rule (`dispatch`) và lệnh gỡ rule (`cleanup`) đều gửi `command = "!wazuh-active-response-block-ip-temp"` (tiền tố `!` cho custom script theo `ARMessageBuilder.validate_command`, không gửi trường `custom` vì `ActiveResponseBody` trên Wazuh 4.9 từ chối HTTP 400) và phân biệt hành động bằng `alert.data.operation` (`"add"` hoặc `"delete"`). Script đọc đúng 1 dòng JSON qua `sys.stdin.readline()` để tương thích `wazuh-execd` 4.2+ (không chờ EOF) và dùng `fcntl.flock` trên `wazuh-ai-rem-state.json.lock` khi cập nhật state TTL.

---

## 2. Ma trận tương thích & Yêu cầu trước khi bật

| Thành phần | Yêu cầu tối thiểu | Ghi chú |
|---|---|---|
| Wazuh Manager API (`:55000`) | `>= 4.7.0` (khuyến nghị `4.9.x`) | Chỉ dùng để điều khiển Active Response; nguồn alert vẫn là Wazuh Indexer `:9200` |
| Victim Agent | Linux (`ubuntu`/`debian`/`rhel`/`rocky`/`alma`), trạng thái `active` | Không chạy cho Windows hoặc `agents_list=["all"]` |
| Firewall trên victim | `iptables` hỗ trợ `-m comment --comment` | Rule gắn handle sở hữu `wazuh-ai-rem:<execution_id>:<hash>` |
| Script đóng gói | `scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh` | Digest `script_sha256` được `ActionRegistry` kiểm tự động từ file đóng gói |

---

## 3. Triển khai script & cấu hình opt-in trên lab

1. **Đối chiếu SHA-256 của script đóng gói** trên máy điều khiển và sau khi chép lên victim (`/var/ossec/active-response/bin/wazuh-active-response-block-ip-temp`):
   ```bash
   sha256sum scripts/wazuh_active_response/wazuh-active-response-block-ip-temp.sh
   ```
   Gán quyền thực thi chuẩn Wazuh trên victim:
   ```bash
   chmod 0750 /var/ossec/active-response/bin/wazuh-active-response-block-ip-temp
   chown root:wazuh /var/ossec/active-response/bin/wazuh-active-response-block-ip-temp
   ```

2. **Khai báo danh sách IP bảo vệ trên victim** (`/etc/wazuh-ai-remediation/protected_ips.conf`, ví dụ RFC 5737):
   ```text
   192.0.2.10   # Wazuh Manager / Indexer
   192.0.2.1    # Lab Gateway / DNS
   198.51.100.1 # Workstation quản trị
   ```

3. **Cài timer cleanup độc lập trên victim** (không phụ thuộc dashboard/LLM còn chạy):
   - Chạy định kỳ mỗi 30 giây qua `systemd` timer hoặc `cron`:
     ```bash
     /var/ossec/active-response/bin/wazuh-active-response-block-ip-temp --cleanup-expired
     ```
   - Script chỉ xóa đúng rule có comment trùng `rule_handle` đã quá `expires_at_epoch`; không bao giờ reset TTL khi nhận callback lặp và không chạm rule quản trị sẵn có.

4. **Bật opt-in trong cấu hình local (không commit lên Git):**
   - Bật `operator_auth.enabled: true` (kèm hash operator qua biến môi trường `SIEM_OPERATOR_PASSWORD_HASH`).
   - Cấu hình `wazuh` (user/credential lấy từ môi trường hoặc file cấu hình local, không lưu credential thật trong Git).
   - Đặt trong `remediation`:
     - `enabled: true`
     - `execution_mode: "wazuh_active_response"`
     - `allowed_live_agent_ids: ["001"]` (chỉ 1 agent victim Linux cụ thể)
     - `protected_ips` gồm Manager/Indexer/Admin/Gateway/DNS
     - `nat_shared_source_ips` gồm các IP NAT/dùng chung cần chặn auto-block
     - `endpoint_probe`: bật `enabled: true`, `mode: "ssh_observe"` với `ssh_user`/`ssh_identity_path` (và `traffic_probe_*` từ Kali lab để kiểm chứng DROP thật); nếu tắt probe (`enabled: false`), cả `verify` và `cleanup` sẽ fail-closed (`endpoint_probe_unconfigured` / `cleanup_verification_unconfigured`) chứ không báo thành công giả.

---

## 4. Khôi phục khẩn cấp & Xử lý khi Cleanup thất bại

- **Tắt nhanh executor trên host điều khiển:** đặt `remediation.enabled: false` (hoặc kích hoạt **Kill Switch** trên `/approvals` để chặn ngay mọi duyệt/dispatch mới mà vẫn giữ quyền cleanup rule đang chạy).
- **Khi `cleanup_status == "failed"` hoặc `status == "uncertain"`:**
  - Tuyệt đối **KHÔNG** dùng `iptables -F` hay xóa toàn bộ bảng firewall vì có thể tự khóa đường quản trị hoặc xóa rule bảo vệ có sẵn.
  - Xem `cleanup_result.rollbacks[0].details.manual_recovery_cmd` hoặc chạy đúng lệnh gỡ theo `resource_handle` trên victim (phân tích token qua `shlex.split` để xử lý đúng dấu ngoặc kép `"..."` của `iptables -S`, không dùng `xargs`):
    ```bash
    python3 -c "import shlex,subprocess,sys; h=sys.argv[1]; lines=subprocess.check_output(['iptables','-S','INPUT'],text=True).splitlines(); tokens=[shlex.split(l) for l in lines if l.strip()]; [subprocess.run(['iptables','-D','INPUT',*t[2:]],check=True) for t in tokens if t[:2]==['-A','INPUT'] and any(t[i]=='--comment' and i+1<len(t) and t[i+1]==h for i in range(len(t)))]" 'wazuh-ai-rem:<execution_id>:<hash>'
    ```
  - Kiểm tra lại trạng thái rule không mute firewall:
    ```bash
    /var/ossec/active-response/bin/wazuh-active-response-block-ip-temp --observe wazuh-ai-rem:<execution_id>:<hash>
    ```
  - Sau khi xác nhận rule đã gỡ sạch và đường quản trị thông suốt, chạy `reconcile` / đánh dấu hoàn tất theo quy trình trong `docs/approval-remediation-implementation-guide.md`.
