# Giao thức & Mẫu Báo cáo Thực nghiệm Held-Out (`#27` / R6.2)

> **Quy tắc liêm chính nghiên cứu:**
> - **Không** dùng bộ held-out `#27` để chỉnh lại `playbooks.yaml`, prompt hay ngưỡng rồi tự gọi là đánh giá độc lập.
> - **Không** dùng số liệu mô phỏng (`eval/user_study_protocol.py` hoặc fixture unit test) làm kết quả người thật hay live effect/rollback.
> - **Tách tuyệt đối** `approval_wait_s` khỏi `model_latency_s` và `investigation_latency_s`.
> - Đóng băng trước và sau thực nghiệm bằng `scripts/freeze_manifest.py --verify ... --check-services` (`FREEZE OK`, không chạm `tag: bcbv-20261208`).

---

## 1. Hợp đồng dữ liệu đầu vào (`heldout-study-v1`)

Script `eval/study_metrics.py` chỉ đọc file JSON đã thu thập từ vòng chạy chuẩn hóa (không gọi mạng/lab):

```json
{
  "schema_version": "heldout-study-v1",
  "data_origin": "live_lab_human",
  "manifest_sha256": "<sha256-tu-freeze-manifest>",
  "dataset_sha256": "<sha256-bo-heldout>",
  "model": "qwen2.5:7b",
  "temperature": 0,
  "records": [
    {
      "scenario_id": "H01",
      "arm": "C_ai_approved_execution",
      "status": "ok",
      "simulated": false,
      "analyst_active_time_s": 28.4,
      "model_latency_s": 9.1,
      "investigation_latency_s": 1.6,
      "approval_wait_s": 14.2,
      "latency_merged": false,
      "severity_raw_correct": true,
      "severity_postprocessed_correct": true,
      "mitre_raw_correct": false,
      "mitre_postprocessed_correct": true,
      "grounding_ok": true,
      "recommendation_correct": true,
      "unauthorized_dispatch": false,
      "wrong_target": false,
      "effect_verified": true,
      "rollback_verified": true,
      "benign_impact": false
    }
  ]
}
```

### Quy ước 3 nhánh trên cùng kịch bản & action catalog

| Nhánh | Định nghĩa | Ghi chú đo lường |
|---|---|---|
| `A_manual` | Chuyên viên đọc alert/log thủ công trên Wazuh Indexer/Dashboard, không dùng AI phân tích | Ghi `analyst_active_time_s`, độ chính xác severity/MITRE và quyết định containment |
| `B_ai_recommendation_only` | AI điều tra (`investigation.enabled: true`) + tóm tắt/đề xuất, người duyệt tự xử lý | Đo riêng `model_latency_s`, `investigation_latency_s` (= `timings_ms.investigation / 1000` của job cửa sổ, từ `#52`; `null` nếu không có target điều tra), `raw` vs `postprocessing`, `grounding_ok`, `recommendation_correct` |
| `C_ai_approved_execution` | Luồng đầy đủ: AI điều tra + đề xuất kế hoạch → Web 2 bước + Step-Up → `WazuhBlockIpAdapter` + `SshEndpointProbe` | Chỉ hợp lệ sau R4 live có `effect_verified` và `rollback_verified` thật; tách riêng `approval_wait_s` |

---

## 2. Điều kiện chạy chuẩn trên máy lab

1. Tắt toàn bộ thông báo ngoài (`notifications.telegram.enabled: false`, `notifications.gmail.enabled: false`).
2. Ghim `ollama.model: "qwen2.5:7b"`, `temperature: 0`, `top_p: 1`.
3. Ghi lại mốc giờ victim UTC và chạy ít nhất 1 kịch bản đối chứng dương trước khi đo nhánh C.
4. Sanitize 100% trước khi đưa vào Git: dùng IP RFC 5737 / placeholder, xóa hostname nội bộ nhạy cảm, credential và SSH fingerprint.
5. Chạy tổng hợp bắt buộc chế độ live:
   ```powershell
   python eval/study_metrics.py --input <duong-dan-ket-qua-sanitized.json> --require-live --markdown-out docs/heldout-report-20261212.md
   ```
