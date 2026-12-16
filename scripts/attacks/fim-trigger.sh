#!/usr/bin/env bash
# Kích hoạt FIM trên file test riêng — rule Wazuh 554 (added), 550 (modified), 553 (deleted).
# Chạy TRÊN MÁY VICTIM: sudo bash fim-trigger.sh   (mất ~2×FIM_WAIT_SECONDS, mặc định 40 s)
set -euo pipefail

TEST_DIR="/opt/wazuh-fim-lab"
TEST_FILE="$TEST_DIR/controlled-marker.txt"
[[ "$(id -u)" -eq 0 ]] || { echo "!! Chạy script bằng root" >&2; exit 1; }
mkdir -p "$TEST_DIR"
chmod 750 "$TEST_DIR"

cleanup() {
  rm -f "$TEST_FILE"
}
trap cleanup EXIT INT TERM

# Realtime FIM (inotify) chỉ báo được file nó kịp đọc: marker phải tồn tại qua một lượt baseline
# rồi mới sửa, nếu không trap EXIT xóa nó trước khi syscheckd thấy (#65 L22: không ra 554/550).
WAIT="${FIM_WAIT_SECONDS:-20}"
[[ "$WAIT" =~ ^[0-9]+$ ]] && (( WAIT >= 15 && WAIT <= 120 )) || {
  echo "!! FIM_WAIT_SECONDS phải là số 15..120" >&2; exit 1; }

echo "[*] Tạo file test FIM: $TEST_FILE"
printf 'baseline %s\n' "$(date +%s)" > "$TEST_FILE"
echo "    [+] Đã tạo; chờ ${WAIT}s để syscheckd ghi baseline (rule 554 added)"
sleep "$WAIT"

printf 'changed %s\n' "$(date +%s)" >> "$TEST_FILE"
echo "    [+] Đã sửa; chờ ${WAIT}s để syscheckd báo thay đổi (rule 550 modified)"
sleep "$WAIT"

echo "[✓] Xong. Khi script thoát, marker bị xóa (rule 553 deleted)."
echo "    Rule dự kiến theo thứ tự: 554 (added), 550 (modified), 553 (deleted)"
