# Local AI SIEM Analyzer

**Phân tích cảnh báo Wazuh bằng AI cục bộ.**

Mô-đun dùng Ollama để tóm tắt cảnh báo, giải thích vì sao rule kích hoạt, đánh giá mức nghiêm trọng và đề xuất bước xác minh cho analyst.

**Nhóm A07** · Đinh Tuấn Dương (`N22DCAT014`) · Nguyễn Trung Nguyên (`N22DCAT039`)

*Đề tài thực tập “Nghiên cứu và xây dựng mô-đun AI cục bộ hỗ trợ phân tích cảnh báo SIEM”*

[![Kiểm thử Python trên main](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/workflows/python-tests.yml/badge.svg?branch=main)](https://github.com/haizzdungnay/local-ai-siem-analyzer/actions/workflows/python-tests.yml)

[Chạy thử](#chạy-thử) · [Tính năng](#dashboard-ai-local) · [Kiến trúc](#kiến-trúc) · [Đánh giá](#đánh-giá) · [Tài liệu](#tài-liệu)

[![Phản hồi AI trên dashboard với mức nghiêm trọng, tóm tắt, rule Wazuh, giả thuyết MITRE và các bước xác minh](docs/images/ai-response-preview.webp)](docs/images/ai-response-preview.webp)

*Mẫu phản hồi với dữ liệu giả lập. Báo cáo xếp mức Medium, giải thích rule 5716 và nêu nhật ký SSH/PAM cần đối chiếu.*

## Chạy thử

### Demo với alert mẫu

Mở PowerShell tại thư mục gốc repo với Python 3.12 và Ollama đang chạy. Demo đọc dữ liệu trong [`eval/samples/`](eval/samples/).

```powershell
python -m pip install -r ai_module/requirements.txt
ollama pull qwen2.5:7b
ollama pull nomic-embed-text
python ai_module/main.py --demo --config ai_module/config.example.yaml
```

### Dashboard với Wazuh Indexer

Dùng chung Python, Ollama và model embedding ở mục trên. Dựng Wazuh và agent, rồi tạo `ai_module/config.yaml` từ `ai_module/config.example.yaml` nếu chưa có. Điền cấu hình kết nối `wazuh_indexer` vào file local. [Dựng lab](docs/setup.md) · [Điều kiện khởi động](Start.md)

```powershell
ollama pull qwen2.5:7b
python Star.py
```

Mở dashboard tại [http://127.0.0.1:8765](http://127.0.0.1:8765). Nhấn `Ctrl+C` để dừng dashboard và tiến trình Ollama do launcher khởi động.

## Dashboard AI local

- **Phân tích theo thời gian.** Chọn khoảng nhanh hoặc tùy chỉnh tới 30 ngày, model và ngôn ngữ Tiếng Việt hoặc English. Theo dõi tiến độ job và bấm vào một cột trên timeline để xem chi tiết hoặc tạo batch con.
- **Đối chiếu bằng chứng.** Báo cáo gồm tóm tắt, severity, MITRE ATT&CK và bước xác minh. Dấu vết SOC tách sự kiện quan sát được, suy luận, bất định và giới hạn dữ liệu.
- **Rà soát kết quả.** Lọc lịch sử theo rule, agent hoặc IP. Phân tích hành vi IP từ Indexer. Ghi trạng thái, severity, tag và ghi chú của analyst. Kết quả AI dùng để hỗ trợ quyết định xử lý.
- **Lập lịch và chia sẻ.** Chạy theo cửa sổ cố định, xuất JSON v2 hoặc v1 tương thích, gửi PDF qua Telegram hoặc bản tóm tắt qua Gmail khi bật từng kênh.

### Cửa sổ cảnh báo và dấu vết SOC

[![Dashboard Wazuh AI Analyst với biểu đồ mật độ cảnh báo theo thời gian và phần nhận xét AI](docs/images/dashboard-preview.webp)](docs/images/dashboard-preview.webp)

*Biểu đồ 104 cảnh báo trong cửa sổ hai giờ của ví dụ giả lập.*

[![Dấu vết SOC của cùng báo cáo, trình bày sự kiện quan sát, suy luận, bất định và giới hạn dữ liệu](docs/images/soc-trace-preview.webp)](docs/images/soc-trace-preview.webp)

*Dấu vết SOC ghi nhận cụm lỗi xác thực và câu hỏi cần xác minh về các phiên PAM.*

<details>
<summary>Chi tiết vận hành và tham khảo thiết kế</summary>

- Launcher kiểm tra Indexer, bật trang Security Tests và giữ cấu hình lab hiện có. Trang kiểm thử cho chọn model trong danh sách cho phép đã cài trên Ollama. [Hướng dẫn khởi động](Start.md)
- Job chạy được trong lúc RAG khởi tạo và ghi trạng thái retrieval vào báo cáo. Dùng **Nạp model trước** để giảm thời gian chờ lượt gọi đầu tiên.
- Khi vượt ngưỡng chi tiết, job dùng số đếm, timeline và nhóm rule do Indexer tổng hợp. JSON xuất có `metrics.window_analysis` để xem thời gian từng chặng. Job kiểm ngân sách ngữ cảnh trước khi gọi Ollama. Khi số đếm token thiếu hoặc model chạm giới hạn đầu ra, báo cáo ghi `partial`. [Runbook kiểm thử](docs/manual-test.md) · [Hợp đồng dữ liệu xuất](docs/data-export-contract.md)
- Dashboard lưu job, lịch và review bằng SQLite trong `ai_module/dashboard_data/`. Giao diện có chế độ tối/sáng, trang tình trạng dịch vụ và thao tác dọn lịch sử theo retention.
- Báo cáo gửi đi dùng dữ liệu đã lọc. Credentials để ở file cấu hình local đã được Git bỏ qua hoặc kho bí mật. [Telegram](docs/telegram.md) · [Gmail](docs/gmail.md) · [Chính sách bảo mật](docs/security-governance.md)

Tham khảo thiết kế từ [Wazuh Dashboard](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/index.html), [Security Onion Alerts](https://docs.securityonion.net/en/2.4/alerts.html), [Security Onion Cases](https://docs.securityonion.net/en/2.4/cases.html) và [OpenSearch Security Analytics](https://docs.opensearch.org/latest/security-analytics/).

</details>

## Kiến trúc

```mermaid
flowchart TD
    accTitle: Luồng phân tích cảnh báo Wazuh
    W["Wazuh<br/>Agent và Manager"] --> I["Indexer :9200"]
    I --> P["Mô-đun Python"]
    R["RAG<br/>Rule và MITRE"] --> P
    P <--> O["Ollama"]
    P --> D["Dashboard<br/>SQLite"]
```

Mô-đun Python đọc alert từ Wazuh Indexer/OpenSearch trên cổng `9200`, trích các trường cần thiết và bổ sung ngữ cảnh RAG phù hợp trước khi gọi Ollama. Manager API trên cổng `55000` dành cho tác vụ quản trị.

<details>
<summary>Cấu hình lab tham chiếu</summary>

| Thành phần | Môi trường |
| --- | --- |
| Host | Windows, i5 thế hệ 12, RTX 3050 4 GB VRAM, 32 GB RAM. Python và Ollama chạy trực tiếp trên host. |
| Mạng VM | VMware Workstation, mỗi VM có một card NAT và một card host-only. |
| SIEM | Ubuntu Server chạy Wazuh Docker all-in-one. |
| Máy thu log | Ubuntu Server và Windows có Wazuh agent. Agent Windows (`002`) Active, thu 3 kênh Event Log mặc định (Application, Security, System); **chưa cài Sysmon** (xác nhận 2026-12-16, `SEC-08`). |
| Máy kiểm thử | Kali, dùng riêng cho kiểm thử lab. |

[Bảng mạng và sơ đồ VM](docs/network.md)

</details>

## Đánh giá

- **Demo và phân tích** dùng `qwen2.5:7b`. `qwen2.5:3b` không còn bắt buộc (preflight không đòi, `#64`), vẫn nằm trong `allowed_models` nếu cần thử nhanh.
- **Baseline giai đoạn 4** dùng `qwen2.5:7b` với RAG và khi tắt RAG trên 33 alert Wazuh đã ẩn danh. Bộ nhãn tham chiếu đang chờ reviewer thứ hai. [Bộ đánh giá và rubric](eval/README.md) · [Kết quả baseline](eval/baseline.md)
- **9B Pentest** dùng cho thử nghiệm riêng. Kết quả ngày 02/12/2026 đo trên các cửa sổ development. [So sánh 7B và 9B](eval/window-context-20261202.md)

## Tài liệu

| Khi cần | Tài liệu |
| --- | --- |
| Dựng và kiểm tra lab | [Cài đặt Wazuh và agent](docs/setup.md) · [Cấu hình mạng](docs/network.md) · [Runbook kiểm thử](docs/manual-test.md) |
| Đọc mã nguồn | [Mô-đun phân tích Python](ai_module/) · [Giao diện dashboard](ai_module/web/) · [Hạ tầng lab](infra/) · [Kiểm thử](tests/) |
| Theo dõi tiến độ | [Kế hoạch bốn giai đoạn](KE_HOACH.md) · [Kế hoạch cải tiến](docs/improvement-plan.md) · [Changelog](CHANGELOG.md) · [Handoff](HANDOFF.md) |

Các hướng mở rộng đang được theo dõi qua tài liệu thiết kế và các mốc nghiệm thu. [Hybrid AI Model Gateway](docs/hybrid-ai-gateway-roadmap.md) · [Agent điều tra và khắc phục có phê duyệt](docs/approval-remediation-agent-roadmap.md) · [Lộ trình R0–R6](docs/approval-remediation-implementation-guide.md) · [Epic #10](https://github.com/haizzdungnay/local-ai-siem-analyzer/issues/10)

### Kiểm tra code

```powershell
python -m pip install -r ai_module/requirements-dev.txt
python -m pytest tests -q
python scripts/check_tracked_secrets.py
python scripts/audit_dependencies.py --requirements ai_module/requirements-dev.txt --allowlist ai_module/pip-audit-allowlist.json
```

Bộ test mặc định dùng mock cho Ollama, ChromaDB và Wazuh để chạy độc lập với lab.

## Giấy phép

MIT © 2026 Dinh Tuan Duong. [LICENSE](LICENSE)
