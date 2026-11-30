# Nghiệm thu context và latency #34, 30/11/2026

Dữ liệu lab đến từ Indexer thật ở chế độ chỉ đọc. Dashboard worker chạy với SQLite tạm, Ollama 0.35.1 và Chroma thật trên Windows, RTX 3050 Laptop GPU 4 GB. RAG dùng corpus con 82 chunk từ các rule và MITRE trong bộ ca và ba cửa sổ. Các tệp JSON ghi model digest, runtime context, độ trễ theo bước, nguồn nhãn và hash dữ liệu đánh giá. Alert gốc, nội dung prompt và địa chỉ nguồn không nằm trong artifact. [Số đo local](window-context-20261130.json)

## Lab với qwen2.5:7b Q4_K_M

`num_ctx=4096`, `num_predict` yêu cầu 768. Đơn vị trong bảng là giây xử lý job. Mỗi cặp gồm một lượt unload model và một lượt kế tiếp có model trong bộ nhớ. RAG bao gồm embedding và truy vấn của cửa sổ.

| Alert | Tắt RAG, nguội | Tắt RAG, nóng | Bật RAG, nguội | Bật RAG, nóng | Embedding + Chroma, nóng |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 65,92 | 48,43 | 73,47 | 49,97 | 2,80 |
| 235 | 75,94 | 50,21 | 67,46 | 40,71 | 1,86 |
| 554 | 69,67 | 46,34 | 62,90 | 43,15 | 2,61 |

Cửa sổ 235 alert ở lượt nóng với RAG bật đạt hai ngưỡng đề xuất 60 giây cho job và 3 giây cho lookup. Lượt kiểm lại trên code cuối mất 67,27 giây và phát `warm_7b_latency_budget_exceeded`. Các lượt 16 và 554 alert nguội có lookup vượt 3 giây. Cả 12 lượt ghi `partial` vì giảm coverage trước khi gọi model. Ở cửa sổ 235 alert, pre-flight giữ 6 nhóm khi RAG tắt. Khi RAG bật, nó giữ 1 nhóm, bỏ 39 nhóm và 9 chunk. Ollama nhận `truncate=false` và `shift=false`.

## So sánh 7B và 9B

Chạy 24 lượt trên sáu ca đã chọn trước, gồm hai ca cho mỗi mức `low`, `medium` và `high`. Các cặp 7B/9B khớp hash của dữ liệu prompt và dùng cùng giới hạn context, output, temperature, seed, ngôn ngữ, schema và `think=false`. Nhãn là draft của một reviewer trên tập development `sanitized-live`.

| Model | RAG | Đúng severity | Schema hợp lệ | Fallback | Trung vị |
| --- | --- | ---: | ---: | ---: | ---: |
| 7B | Tắt | 2/6 | 6/6 | 0/6 | 28,3 s |
| 7B | Bật | 3/6 | 6/6 | 0/6 | 34,8 s |
| 9B Pentest | Tắt | 3/6 | 3/6 | 3/6 | 98,0 s |
| 9B Pentest | Bật | 1/6 | 1/6 | 5/6 | 116,5 s |

Giữ 7B làm baseline. 9B Pentest và các alias tương ứng chỉ mở cho đánh giá vì fallback 8/12 và độ trễ cao hơn. Cả hai là Q4_K_M. Tăng output cap lên 1.530 giúp 9B trả JSON hợp lệ cho ca `ssh-5712-01`, với 210,6 giây và mức `medium` so với nhãn `high`. Phép thử gợi ý output budget ảnh hưởng schema. Kiến trúc, template và fine-tuning vẫn là các yếu tố cần đối chứng riêng. Ma trận nhầm lẫn đầy đủ nằm trong JSON.

## Canary và hợp đồng cloud

- Cả 7B và 9B đạt 4/4 vị trí ở canary có schema riêng. Canary dùng prompt SOC tự do từng bỏ sót dấu mốc, đã giữ kết quả thử đầu trong artifact.
- Canary cloud đạt 4/4 qua relay đã cấu hình với `ag/gemini-4-argon-low`, usage 3.322 token đầu vào và 65 token đầu ra. Thời gian sự kiện đầu 6,27 giây và tổng 6,72 giây. Relay bọc JSON trong code fence, parser canary đọc lại và kiểm bốn field chính xác. Lượt trực tiếp OpenAI trả HTTP 401. Các lượt relay trước khi chuẩn hóa code fence được ghi riêng. Chỉ fixture tổng hợp đi qua cloud. [Số đo cloud](window-context-cloud-20261130.json)
- CI kiểm adapter bằng mock stream gồm usage hợp lệ, thiếu usage, hết token, vượt input/output, pre-flight chặn và opt-in. Adapter cần transport do caller truyền, dashboard hiện chạy Ollama.

## Chạy lại

```powershell
python -B eval/window_context_eval.py --config <config-lab> --ollama <ollama-local> --output <json-moi>
python -B eval/window_context_eval.py --cloud-base-url <endpoint-v1> --cloud-model <model> --output <json-cloud-moi>
```

Lệnh cloud đọc `SIEM_CONTEXT_CLOUD_API_KEY` nếu relay yêu cầu xác thực. `--cloud-base-url` và `--cloud-model` chỉ chạy canary tổng hợp. `implementation_sha256` ghi code dùng cho ma trận. `final_warm_check` ghi hash và kết quả sau bổ sung cảnh báo latency và ghi số đo cho job không có model result.
