# So sánh qwen2.5:7b và 9B Pentest trên GPU 16 GB, 02/12/2026

Mục đích: kiểm tra xem kết luận #34 (30/11, RTX 3050 Laptop 4 GB) rằng "9B chỉ dùng để đánh giá" có phải do phần cứng hay không. Đây là dữ liệu **development**, không phải held-out. Nhãn là draft của một reviewer.

Môi trường: Windows, RTX 5070 Ti 16 GB, Ollama 0.40.19, code `a8c778c` (nhánh `claude/ollama-context-estimate-20261201`, có estimator `utf8_digit_hex_v2`). Harness dùng `eval/window_context_eval.py` kèm `--window` (cửa sổ mặc định đã hết hạn lưu trữ) với 3 cửa sổ lab ngày 01/12. Tham số giữ đúng như 30/11: `num_ctx=4096`, `max_tokens=768`, temperature 0, seed 42, `think=false`, tiếng Anh. Digest: 7B `845dbda0ea48`, 9B `f60ef1d59edb` (8.95B, Q4_K_M; dùng alias `:Q4_K_M` của bản `:latest`, cùng digest). Số liệu đầy đủ ở [window-context-20261202.json](window-context-20261202.json).

## 1. Đường cửa sổ (`analyze_aggregate`), 6 ca chốt trước

| Model | RAG | Schema hợp lệ | Fallback | Đúng severity | Trung vị |
| --- | --- | ---: | ---: | ---: | ---: |
| 7B | Tắt | 6/6 | 0/6 | 2/6 | 2,0 s |
| 7B | Bật | 6/6 | 0/6 | 2/6 | 2,5 s |
| 9B Pentest | Tắt | **1/6** | 5/6 | 1/6 | 6,7 s |
| 9B Pentest | Bật | **0/6** | 6/6 | 0/6 | 7,0 s |

- 9B đạt schema **1/12**, kém hơn cả 4/12 đo trên GPU 4 GB ngày 30/11. 11/12 lượt hỏng có `done_reason=length` và `status=output_truncated`: model viết dài vượt 768 token output nên không đóng được JSON. Như vậy nguyên nhân **không phải phần cứng**. Nó nằm ở độ dài output của model dưới cùng một giới hạn token. Báo cáo 30/11 cũng thấy tăng giới hạn output lên 1.530 thì sửa được một ca.
- 7B: schema 12/12, nhưng đúng severity chỉ 4/12 và **luôn đánh thấp**: `high` thành `medium` 4/4 lượt, `medium` thành `low` 3/4 lượt. Severity do model tự đánh không đáng tin. Đây là căn cứ cho việc lấy nhánh từ code (playbook) làm mức sàn.
- Canary nhắc lại marker: đạt cả hai model.

## 2. Phần lab 7B (cửa sổ 01/12, `num_ctx=4096`)

12/12 lượt `partial` vì pre-flight cắt coverage. Cửa sổ 174 alert / 95 nhóm chỉ còn giữ 4 nhóm khi tắt RAG và 1 nhóm khi bật RAG. Thời gian job khi model đã nạp sẵn: 2,8–3,8 s (30/11 trên GPU 4 GB: 40–50 s). Ở `num_ctx=4096`, độ phủ quá thấp để phân tích có nghĩa. Dashboard production dùng 16384.

## 3. Đường `analyze_alert` + playbook (`eval/playbook_ab_smoke.py`, 72 lượt)

4 mẫu tổng hợp (5760, 5715, 5402, 5503) × A/B/C × 3 lần mỗi model, tiếng Việt:

| Chỉ số | 7B | 9B |
| --- | ---: | ---: |
| JSON hợp lệ | 36/36 | 30/36 (6 lỗi đều ở cấu hình B "playbook qua RAG", 5715 và 5503, 3/3 lần, 31–35 s) |
| JSON hợp lệ ở cấu hình C (playbook tin cậy, cách hệ thống dùng) | 12/12 | 12/12 |
| Model bỏ sót tín hiệu (model "không", regex "có") | 9/27 | 6/27 |
| Model nói "có" khi regex "không" | 0 | 0 |
| Trung vị latency | 2,8 s | 5,4 s |

Ở cấu hình C, nhánh hiệu lực luôn do code chọn (`branch_verified=false`, `needs_evidence`). 9B đánh severity sát với nhánh code hơn (medium ở cả 4 mẫu), còn 7B đánh low ở 3/4 mẫu. Ở temperature 0 cả hai model cho kết quả giống hệt nhau qua 3 lần chạy.

## Kết luận theo tiêu chí ghi trước khi chạy

- Cổng G1 (JSON hợp lệ): 9B **trượt** trên cả hai đường (cửa sổ 1/12, alert 30/36). Giữ `qwen2.5:7b` làm baseline. Danh sách chặn 9B khỏi dashboard của #37 vẫn đúng.
- Ưu điểm của 9B (bỏ sót tín hiệu ít hơn, không đánh thấp severity) chỉ có ý nghĩa khi JSON ổn định. Hướng tiếp theo, nếu cần: đo lại với `max_tokens` lớn hơn hoặc schema output ngắn hơn. Đây là thay đổi cấu hình, phải đo riêng và không trộn vào held-out.
- Giới hạn: một lượt mỗi cấu hình trên đường cửa sổ, 6 ca development, mẫu `analyze_alert` là dữ liệu tổng hợp. Không suy ra độ chính xác tổng quát.
