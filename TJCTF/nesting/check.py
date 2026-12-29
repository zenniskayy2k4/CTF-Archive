import struct
import os
import json

width = 800
height = 50
tracks_data = []

print("[*] Đang đo tần số sóng âm (Zero-Crossings) của 50 Track để Unshuffle...")

for i in range(2, 52):
    filename = f"track_{i}.bin"
    if not os.path.exists(filename):
        continue
    
    with open(filename, "rb") as f:
        data = f.read()
        
    num_samples = len(data) // 4
    if num_samples == 0: continue
    samples = struct.unpack(f"<{num_samples}f", data)
    
    # 1. Đếm Zero-Crossings để tìm ra tần số gốc của Track
    zero_crossings = 0
    for j in range(1, num_samples):
        # Nếu đổi dấu từ âm sang dương hoặc ngược lại
        if (samples[j-1] > 0 and samples[j] < 0) or (samples[j-1] < 0 and samples[j] > 0):
            zero_crossings += 1
            
    # 2. Quét biên độ để lấy nét vẽ (Pixel)
    row = []
    chunk_size = num_samples // width
    if chunk_size > 0:
        for x in range(width):
            start = x * chunk_size
            end = start + chunk_size
            window = samples[start:end]
            peak = max((abs(s) for s in window), default=0)
            row.append(1 if peak > 0.05 else 0)
    else:
        row = [0] * width
        
    tracks_data.append({
        'tid': i,
        'zc': zero_crossings,
        'row': row
    })

# 3. Mấu chốt: Sắp xếp lại 50 tracks theo đúng thứ tự tần số từ cao xuống thấp
tracks_data.sort(key=lambda x: x['zc'], reverse=True)

pixels = [t['row'] for t in tracks_data]

# Xuất ra HTML Canvas
html = f"""<html>
<body style="background: #222; text-align: center; padding: 20px;">
    <h2 style="color: white;">Nesting - Unshuffled Spectrogram</h2>
    <p style="color: #aaa;">Các dải âm thanh đã được trả về đúng cao độ!</p>
    <canvas id="c" width="{width}" height="{height}" style="border: 1px solid lime; image-rendering: pixelated; width: 100%; max-width: 1400px;"></canvas>
    <script>
        const ctx = document.getElementById('c').getContext('2d');
        const pixels = {json.dumps(pixels)};
        ctx.fillStyle = "black";
        ctx.fillRect(0, 0, {width}, {height});
        ctx.fillStyle = "lime";
        for (let y = 0; y < {height}; y++) {{
            for (let x = 0; x < {width}; x++) {{
                if (pixels[y][x]) ctx.fillRect(x, y, 1, 1);
            }}
        }}
    </script>
</body>
</html>"""

with open("flag_spectrogram.html", "w", encoding="utf-8") as f:
    f.write(html)

print("[+] Hoàn tất! Hãy mở file 'flag_spectrogram.html' bằng trình duyệt web. Chữ Flag sẽ hiện ra hoàn hảo!")