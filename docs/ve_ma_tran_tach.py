"""Vẽ ma trận nhầm lẫn mức nghiêm trọng thành 2 hình riêng.

Hàng = nhãn kỳ vọng, cột = mức mô hình đưa ra.
Số liệu: Bảng 4.8 (A, có RAG) và Bảng 4.9 (B, không RAG).

Chạy:  python ve_ma_tran_tach.py
Xuất (cạnh file script):
    ma_tran_co_rag.png / .svg
    ma_tran_khong_rag.png / .svg
"""
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap

THU_MUC = Path(__file__).parent
NHAN = ["low", "medium", "high"]

MA_TRAN = {
    "ma_tran_co_rag": ("A (có RAG)", np.array([[13, 0, 0],
                                               [7, 5, 1],
                                               [0, 4, 3]])),
    "ma_tran_khong_rag": ("B (không RAG)", np.array([[12, 1, 0],
                                                     [7, 5, 1],
                                                     [1, 4, 2]])),
}

CMAP = LinearSegmentedColormap.from_list(
    "xanh", ["#f3f8fe", "#9dc8f7", "#338ced", "#1757ac", "#0e3d7e"]
)
# Dùng chung thang màu để hai hình so sánh được với nhau
VMAX = max(m.max() for _, m in MA_TRAN.values())

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11})


def ve(ten_file, tieu_de, m):
    fig, ax = plt.subplots(figsize=(3.8, 3.6))
    ax.imshow(m, cmap=CMAP, vmin=0, vmax=VMAX)

    for i in range(3):
        for j in range(3):
            v = m[i, j]
            mau_chu = "white" if v > VMAX * 0.45 else "#1f2937"
            ax.text(j, i, str(v), ha="center", va="center",
                    fontsize=13, color=mau_chu)

    ax.set_xticks(range(3), NHAN)
    ax.set_yticks(range(3), NHAN)
    ax.set_xlabel("Mức mô hình đưa ra")
    ax.set_ylabel("Nhãn kỳ vọng", labelpad=14)
    ax.set_title(tieu_de, fontsize=11, pad=8)  # xóa dòng này nếu chỉ dùng caption Word

    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_linewidth(0.8)
        s.set_color("#333333")

    fig.tight_layout()
    fig.savefig(THU_MUC / f"{ten_file}.png", dpi=300, bbox_inches="tight")
    fig.savefig(THU_MUC / f"{ten_file}.svg", bbox_inches="tight")
    plt.close(fig)
    print("Đã lưu", THU_MUC / f"{ten_file}.png")


for ten_file, (tieu_de, m) in MA_TRAN.items():
    ve(ten_file, tieu_de, m)
