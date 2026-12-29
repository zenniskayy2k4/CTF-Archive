import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont
import string
import os

FONT_PATH = "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"
if not os.path.exists(FONT_PATH):
    FONT_PATH = "LiberationSans-Bold.ttf"

# Đọc file ảnh debug_round_1.png từ lượt chạy mới nhất của bạn
img = cv2.imread("debug_round_1.png", cv2.IMREAD_GRAYSCALE)
if img is None:
    print("[-] Không tìm thấy file debug_round_1.png.")
    exit(1)

# Lấy 4 ô đầu tiên của hàng 1 để làm mẫu dò
cells = [img[0:256, i*256:(i+1)*256] for i in range(4)]

CHARSET = string.ascii_uppercase + string.ascii_lowercase + string.digits

print("[*] Đang tự động dò tìm thông số tối ưu bằng tối đa hóa Margin...")
best_params = None
best_avg_margin = -1

# Quét qua các chu kỳ chia hết cho 256
for period in [8, 16, 32]:
    for anchor in ["mm", "la"]:
        for font_size in range(5, period):
            try:
                font = ImageFont.truetype(FONT_PATH, font_size)
            except Exception:
                continue
                
            # Tạo trước templates cho CHARSET
            templates = {}
            for char in CHARSET:
                temp_img = Image.new('L', (256, 256), 0)
                draw = ImageDraw.Draw(temp_img)
                for y in range(0, 256, period):
                    for x in range(0, 256, period):
                        if anchor == "mm":
                            draw.text((x + period/2, y + period/2), char, fill=255, font=font, anchor="mm")
                        else:
                            draw.text((x + 1, y), char, fill=255, font=font)
                
                template_arr = np.array(temp_img)
                template_blur = cv2.GaussianBlur(template_arr, (5, 5), 0)
                templates[char] = cv2.absdiff(template_arr, template_blur)
                
            total_margin = 0
            decoded_chars = []
            
            for idx, cell in enumerate(cells):
                cell_blur = cv2.GaussianBlur(cell, (5, 5), 0)
                cell_edges = cv2.absdiff(cell, cell_blur)
                
                crop_size = 256 - period
                start = period // 2
                end = start + crop_size
                cell_crop = cell_edges[start:end, start:end]
                
                scores = []
                for char in CHARSET:
                    res = cv2.matchTemplate(templates[char], cell_crop, cv2.TM_CCOEFF_NORMED)
                    _, max_val, _, _ = cv2.minMaxLoc(res)
                    scores.append((char, max_val))
                    
                # Sắp xếp điểm số từ cao xuống thấp
                scores = sorted(scores, key=lambda x: x[1], reverse=True)
                best_char, best_score = scores[0]
                runner_up_char, runner_up_score = scores[1]
                
                decoded_chars.append(best_char)
                # Biên độ lệch (Margin) giữa chữ khớp nhất và chữ khớp nhì
                total_margin += (best_score - runner_up_score)
                
            avg_margin = total_margin / len(cells)
            decoded_str = "".join(decoded_chars)
            
            # Nếu margin trung bình cao vượt trội (> 0.05), chứng tỏ các chữ mẫu đã khớp rất tốt
            if avg_margin > 0.05:
                print(f"-> Thử: PERIOD={period:<2} | FONT_SIZE={font_size:<2} | ANCHOR={anchor:<2} => Đoán: '{decoded_str}' (Margin chênh lệch: {avg_margin:.4f})")
                
                if avg_margin > best_avg_margin:
                    best_avg_margin = avg_margin
                    best_params = (period, font_size, anchor, decoded_str)

print("\n" + "="*50)
if best_params:
    print(f"[+] THÔNG SỐ TỐI ƯU NHẤT TÌM ĐƯỢC (TỰ ĐỘNG):")
    print(f"    - PERIOD = {best_params[0]}")
    print(f"    - FONT_SIZE = {best_params[1]}")
    print(f"    - ANCHOR = '{best_params[2]}'")
    print(f"    - Dự đoán chuỗi hàng 1 của ảnh hiện tại: '{best_params[3]}'")
else:
    print("[-] Không tìm thấy cấu hình nào khớp vượt trội. Vui lòng kiểm tra lại ảnh gốc.")
print("="*50)