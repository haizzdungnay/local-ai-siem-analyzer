# So sánh gán nhãn MITRE: mapper (code) vs nhãn tĩnh Wazuh

> Lưu ý: `mitre_ids` expected do tác giả gán trước đây và phần lớn chép lại nhãn tĩnh của Wazuh. Bất đồng giữa mapper và expected KHÔNG tự động là lỗi mapper; cần người phân xử (bảng bất đồng bên dưới kèm định nghĩa ATT&CK). Expected không bị sửa.
> Mapper chạy trên đúng 1 alert/ca (không có ngữ cảnh chuỗi hành vi của cửa sổ), nên các luật cần nhiều alert (brute-force >=5, tạo rồi xóa, đăng nhập sau brute-force) chỉ phát huy ở đường cửa sổ.

Mapper `mitre-evidence-v1`, 33 ca. Tier: E = evidence, H = hypothesis.

## Tổng (micro)

| Phương pháp | Precision | Recall | Exact-match | TP/pred/exp |
|---|---|---|---|---|
| Mapper (code) | 0.789 | 0.714 | 24/33 | 15/19/21 |
| Nhãn tĩnh Wazuh | 0.724 | 1.0 | 27/33 | 21/29/21 |

## Theo ca

| Ca | Rule | Expected | Mapper | Tĩnh Wazuh | Mapper đúng hoàn toàn |
|---|---|---|---|---|---|
| ambiguous-506-01 | 506 | T1562.001 | T1562.001(H) | T1562.001 | có |
| ambiguous-510-01 | 510 | - | - | - | có |
| benign-23502-01 | 23502 | - | - | - | có |
| benign-23502-02 | 23502 | - | - | - | có |
| benign-23502-03 | 23502 | - | - | - | có |
| benign-23502-04 | 23502 | - | - | - | có |
| benign-23502-05 | 23502 | - | - | - | có |
| benign-23502-06 | 23502 | - | - | - | có |
| benign-503-01 | 503 | - | - | - | có |
| benign-5402-01 | 5402 | - | - | T1548.003 | có |
| benign-5501-01 | 5501 | - | - | T1078 | có |
| benign-5501-02 | 5501 | - | - | T1078 | có |
| benign-5502-01 | 5502 | - | - | - | có |
| benign-5502-02 | 5502 | - | - | - | có |
| benign-5715-01 | 5715 | - | - | T1021, T1078 | có |
| fim-553-01 | 553 | T1070.004, T1485 | - | T1070.004, T1485 | không |
| fim-554-01 | 554 | - | - | - | có |
| fim-554-02 | 554 | - | - | - | có |
| ssh-2502-01 | 2502 | T1110 | T1110(E) | T1110 | có |
| ssh-40112-01 | 40112 | T1078, T1110 | T1021.004(E), T1078(H), T1110(E) | T1078, T1110 | không |
| ssh-40112-02 | 40112 | T1078, T1110 | T1021.004(E), T1078(H), T1110(E) | T1078, T1110 | không |
| ssh-5503-01 | 5503 | T1110.001 | T1110.001(H) | T1110.001 | có |
| ssh-5503-02 | 5503 | T1110.001 | T1110.001(H) | T1110.001 | có |
| ssh-5503-03 | 5503 | T1110.001 | T1110.001(H) | T1110.001 | có |
| ssh-5710-01 | 5710 | T1021.004, T1110.001 | T1110.001(H) | T1021.004, T1110.001 | không |
| ssh-5710-02 | 5710 | - | T1110.001(H) | T1021.004, T1110.001 | không |
| ssh-5712-01 | 5712 | T1110 | T1110(E) | T1110 | có |
| ssh-5760-01 | 5760 | T1021.004, T1110.001 | T1110.001(H) | T1021.004, T1110.001 | không |
| ssh-5760-02 | 5760 | T1021.004, T1110.001 | T1110.001(H) | T1021.004, T1110.001 | không |
| ssh-5760-03 | 5760 | T1021.004, T1110.001 | T1110.001(H) | T1021.004, T1110.001 | không |
| web-31101-01 | 31101 | - | - | - | có |
| web-31105-01 | 31105 | - | T1059.007(H) | T1059.007 | không |
| web-31151-01 | 31151 | T1595.002 | T1595.002(H) | T1595.002 | có |

## Bất đồng mapper vs expected (cần phân xử)

| Ca | Rule | Kỹ thuật | Loại | Tier | Lý do | Có trong nhãn tĩnh | Định nghĩa ATT&CK |
|---|---|---|---|---|---|---|---|
| fim-553-01 | 553 | T1070.004 | mapper_thiếu | - | single_deletion_no_context | có | File Deletion: xóa file để che dấu vết/dọn công cụ sau xâm nhập. |
| fim-553-01 | 553 | T1485 | mapper_thiếu | - | single_deletion_no_context | có | Data Destruction: phá hủy dữ liệu/file hàng loạt làm mất khả dụng. |
| ssh-40112-01 | 40112 | T1021.004 | mapper_thêm | evidence | ssh_login_after_failures | không | SSH: dùng tài khoản hợp lệ đăng nhập qua SSH để điều khiển hệ thống từ xa. |
| ssh-40112-02 | 40112 | T1021.004 | mapper_thêm | evidence | ssh_login_after_failures | không | SSH: dùng tài khoản hợp lệ đăng nhập qua SSH để điều khiển hệ thống từ xa. |
| ssh-5710-01 | 5710 | T1021.004 | mapper_thiếu | - | failure_not_remote_service_use | có | SSH: dùng tài khoản hợp lệ đăng nhập qua SSH để điều khiển hệ thống từ xa. |
| ssh-5710-02 | 5710 | T1110.001 | mapper_thêm | hypothesis | auth_failures<5 | có | Password Guessing: thử nhiều mật khẩu cho tài khoản đích. |
| ssh-5760-01 | 5760 | T1021.004 | mapper_thiếu | - | failure_not_remote_service_use | có | SSH: dùng tài khoản hợp lệ đăng nhập qua SSH để điều khiển hệ thống từ xa. |
| ssh-5760-02 | 5760 | T1021.004 | mapper_thiếu | - | failure_not_remote_service_use | có | SSH: dùng tài khoản hợp lệ đăng nhập qua SSH để điều khiển hệ thống từ xa. |
| ssh-5760-03 | 5760 | T1021.004 | mapper_thiếu | - | failure_not_remote_service_use | có | SSH: dùng tài khoản hợp lệ đăng nhập qua SSH để điều khiển hệ thống từ xa. |
| web-31105-01 | 31105 | T1059.007 | mapper_thêm | hypothesis | web_rule_static | có | JavaScript: thực thi mã JavaScript (kể cả chèn qua web). |
