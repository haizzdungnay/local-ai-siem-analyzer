---
name: Lỗi kiểm thử tay
about: Báo lỗi phát hiện khi chạy một ca trong docs/manual-test-plan-20261214.md
title: "[Test][<MÃ-CA>] "
labels: bug
assignees: ''
---

<!--
Mẫu chuẩn: docs/manual-test-plan-20261214.md Mục 4.
KHÔNG dán token, App Password, mật khẩu, JWT, SSH key/fingerprint, IP lab thật, hostname, username thật,
email hay chat ID. Dùng placeholder (<VICTIM_IP>, <KALI_IP>, <ADMIN_IP>, <VICTIM_HOST>, <LAB_USER>) hoặc IP RFC 5737.
-->

## Mã ca và tài liệu
- Mã ca: <ví dụ TG-08> — `docs/manual-test-plan-20261214.md`
- Issue nhóm: #<số issue nhóm>

## Môi trường
- Commit: <SHA đầy đủ>   - Ngày giờ (UTC): <YYYY-MM-DD HH:MM>
- Host: <OS, Python>   - Ollama: <version>, model <tên + digest 12 ký tự>
- Wazuh: <version>   - Trình duyệt: <tên + version>
- Cấu hình liên quan (chỉ tên khóa và giá trị không bí mật): <...>

## Mức độ
<Blocker | Critical | Major | Minor | Trivial> — lý do: <1 câu>

## Bước tái hiện
1.
2.
3.

## Kết quả mong đợi
<trích cột "Kỳ vọng" của mã ca>

## Kết quả thực tế
<mô tả; mã lỗi/HTTP status; trạng thái job/delivery/execution>

## Bằng chứng (đã che)
- ID liên quan: job `<id>` / delivery `<id>` / plan `<id>` / execution `<id>` / request_id `<...>`
- Log/API (cắt đúng đoạn, đã che):

```text
<trích đoạn>
```

- Ảnh chụp (đã che):

## Tần suất
<Luôn luôn | n/m lần | Một lần, chưa tái hiện được>

## Ảnh hưởng an toàn
- Có dispatch/thay đổi trên victim không: <không | có — mô tả, đã dọn chưa>
- Có lộ dữ liệu nhạy cảm không: <không | có — loại dữ liệu, đã thu hồi chưa>

## Cách vòng tạm thời
<nếu có>

## Kiểm tra trước khi gửi
- [ ] Không có token, App Password, mật khẩu, JWT, SSH key/fingerprint
- [ ] Không có IP lab thật, hostname, username thật, email, chat ID
- [ ] Đã ghi số issue này vào cột "Bằng chứng / Issue" của mã ca
