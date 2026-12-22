"""Vẽ ma trận nhầm lẫn mức nghiêm trọng (Hình 4.1) — bản tối giản.

Hàng = nhãn kỳ vọng, cột = mức mô hình đưa ra.
Số liệu lấy từ Bảng 4.8 (cấu hình A, có RAG) và Bảng 4.9 (cấu hình B, không RAG).

Chạy:  python docs/confusion_matrix.py
Xuất:  ma_tran_nham_lan.png (300 dpi, chèn Word) và ma_tran_nham_lan.svg
"""
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap

NHAN = ["low", "medium", "high"]

MA_TRAN = {
    "A (có RAG)": np.array([[13, 0, 0],
                            [7, 5, 1],
                            [0, 4, 3]]),
    "B (không RAG)": np.array([[12, 1, 0],
                               [7, 5, 1],
                               [1, 4, 2]]),
}

# Một tông xanh, nhạt -> đậm (ô 0 gần như trắng)
CMAP = LinearSegmentedColormap.from_list(
    "xanh", ["#f3f8fe", "#9dc8f7", "#338ced", "#1757ac", "#0e3d7e"]
)
VMAX = max(m.max() for m in MA_TRAN.values())  # dùng chung thang màu cho 2 hình

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11})
fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.4))

for ax, (ten, m) in zip(axes, MA_TRAN.items()):
    ax.imshow(m, cmap=CMAP, vmin=0, vmax=VMAX)

    # Số trong ô: chữ trắng trên nền đậm, chữ tối trên nền nhạt
    for i in range(3):
        for j in range(3):
            v = m[i, j]
            mau_chu = "white" if v > VMAX * 0.45 else "#1f2937"
            ax.text(j, i, str(v), ha="center", va="center",
                    fontsize=13, color=mau_chu)

    ax.set_xticks(range(3), NHAN)
    ax.set_yticks(range(3), NHAN)
    ax.set_xlabel("Mức mô hình đưa ra")
    ax.set_title(ten, fontsize=11, pad=8)

    # Các ô sát nhau, chỉ giữ một khung viền mảnh bao ngoài
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_linewidth(0.8)
        s.set_color("#333333")

axes[0].set_ylabel("Nhãn kỳ vọng", labelpad=14)

fig.tight_layout()
fig.savefig("ma_tran_nham_lan.png", dpi=300, bbox_inches="tight")
fig.savefig("ma_tran_nham_lan.svg", bbox_inches="tight")
print("Đã lưu ma_tran_nham_lan.png và ma_tran_nham_lan.svg")
