import os
import subprocess
from PIL import Image
import numpy as np

DJXL = "djxl"
INPUT = "flag.jxl"
FULL_PNG = "full_perfect.png"

# Giải mã bản hoàn chỉnh để làm mốc so sánh
subprocess.run([DJXL, INPUT, FULL_PNG], capture_output=True)
full_img = np.array(Image.open(FULL_PNG).convert('L')) # Chuyển trắng đen để tính toán nhanh

grid = [
    "!\"#$%&'()*+,-./ ",
    "0123456789:;<=>?",
    "@ABCDEFGHIJKLMNO",
    "PQRSTUVWXYZ[\\]^_",
    "`abcdefghijklmno",
    "pqrstuvwxyz{|}~ "
]
grid = [r.ljust(16) for r in grid]

file_size = os.path.getsize(INPUT)
found_blocks = {} # Lưu kích thước file mà tại đó block hiện rõ

print(f"Đang phân tích độ sắc nét lũy tiến (Total: {file_size} bytes)...")

# Quét từ 1% đến 100% file, nhảy mỗi 4KB
for size in range(int(file_size*0.01), file_size + 4096, 4096):
    chunk_jxl = "chunk.jxl"
    chunk_png = "chunk.png"
    
    with open(chunk_jxl, "wb") as f:
        with open(INPUT, "rb") as orig:
            f.write(orig.read(size))
            
    # Giải mã với --allow_partial_files
    subprocess.run([DJXL, chunk_jxl, chunk_png, "--allow_partial_files"], capture_output=True)
    if not os.path.exists(chunk_png): continue
    
    curr_img = np.array(Image.open(chunk_png).convert('L'))
    
    for r in range(6):
        for c in range(16):
            if (r, c) in found_blocks: continue
            
            y, x = r*256, c*256
            block_curr = curr_img[y:y+256, x:x+256]
            block_full = full_img[y:y+256, x:x+256]
            
            # Tính độ tương đồng (Correlation) hoặc Diff
            # Nếu block hiện tại đã giống hệt block gốc (sai số cực nhỏ)
            diff = np.mean(np.abs(block_curr.astype(float) - block_full.astype(float)))
            
            # Nếu diff < 0.1 (coi như đã load xong block đó)
            if diff < 0.1:
                # Kiểm tra xem ô đó có phải ô trống không (Standard Deviation > 0)
                if np.std(block_full) > 1:
                    found_blocks[(r, c)] = size
                    char = grid[r][c]
                    print(f"[FOUND] {size:7} bytes | Ô ({r},{c}) hiện rõ -> '{char}'")

# Sắp xếp lại theo thứ tự size (Order of appearance)
sorted_chars = sorted(found_blocks.items(), key=lambda item: item[1])
flag = "".join([grid[r][c] for (r, c), size in sorted_chars])

print("\n--- FLAG FINAL ORDER ---")
print(flag)