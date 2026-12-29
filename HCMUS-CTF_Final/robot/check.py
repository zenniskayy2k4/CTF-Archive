import base64
import io
import os
import string
import urllib.request
from pwn import *
from PIL import Image, ImageDraw, ImageFont
import cv2
import numpy as np

context.log_level = 'debug'  # Tắt log chi tiết của pwntools để tập trung vào output chính

# ==================== CẤU HÌNH ====================
HOST = 'robot.blackpinker.com'
PORT = 1337
TOKEN = 'S2VhL2wqpBahyqhMOLx8TK6Zk+m66XBuf90XnBHne2bAqMp2qCRBpx07lgmtekLWxEvWijpoSIj5anKMjXEq+qpnG12l9b9kBguc1SPvfKvDvzrZ9pVr0NzDiZ9Q'

PROMPT_DELIMITER = b"Answer:" 
FONT_SIZE = 12
PERIOD = 16  # Chu kỳ của watermark là 16 pixel
# ==================================================

# Tự động tìm kiếm font hệ thống
FONT_PATHS = [
    "LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/liberation-sans/LiberationSans-Bold.ttf",
]

font = None
for path in FONT_PATHS:
    if os.path.exists(path):
        try:
            font = ImageFont.truetype(path, FONT_SIZE)
            print(f"[+] Đã tải thành công font từ: {path}")
            break
        except Exception:
            pass

if font is None:
    print("[*] Đang tải font từ link dự phòng GitHub...")
    url = "https://raw.githubusercontent.com/holylance98/typography/main/LiberationSans-Bold.ttf"
    try:
        urllib.request.urlretrieve(url, "LiberationSans-Bold.ttf")
        font = ImageFont.truetype("LiberationSans-Bold.ttf", FONT_SIZE)
        print("[+] Tải font hoàn tất!")
    except Exception as e:
        print(f"[-] Lỗi tải font: {e}")
        exit(1)

# Tập ký tự quét mẫu đầy đủ chữ hoa, chữ thường và chữ số
CHARSET = string.ascii_uppercase + string.ascii_lowercase + string.digits

def generate_grid_template(char, size=256, period=16):
    """Vẽ mạng lưới grid mẫu cho ký tự"""
    img = Image.new('L', (size, size), 0)
    draw = ImageDraw.Draw(img)
    for y in range(0, size, period):
        for x in range(0, size, period):
            draw.text((x + 1, y), char, fill=255, font=font)
    return np.array(img)

# --- BƯỚC QUAN TRỌNG: Tính toán trước biên cạnh cho tất cả 62 ký tự (Precomputing) ---
print("[*] Đang tính toán trước các mẫu ký tự (Precomputing)...")
PRECOMPUTED_TEMPLATES = {}
for char in CHARSET:
    template = generate_grid_template(char, size=256, period=PERIOD)
    template_blur = cv2.GaussianBlur(template, (5, 5), 0)
    template_edges = cv2.absdiff(template, template_blur)
    PRECOMPUTED_TEMPLATES[char] = template_edges
print("[+] Tính toán trước thành công! Bộ giải đã sẵn sàng.")


def solve_cell(cell_img, period=16):
    """Khớp mẫu cực nhanh sử dụng các template đã tính toán trước"""
    cell_blur = cv2.GaussianBlur(cell_img, (5, 5), 0)
    cell_edges = cv2.absdiff(cell_img, cell_blur)
    
    # Cắt lấy vùng trung tâm 240x240 để loại bỏ nhiễu đường viền ô
    crop_size = 256 - period
    start = period // 2
    end = start + crop_size
    cell_crop = cell_edges[start:end, start:end]
    
    best_char = '?'
    best_score = -1.0
    
    # Duyệt cực nhanh trên RAM mà không cần gọi lại PIL hay GaussianBlur trên mẫu
    for char in CHARSET:
        template_edges = PRECOMPUTED_TEMPLATES[char]
        
        # Chỉ chạy duy nhất lệnh so khớp của OpenCV
        res = cv2.matchTemplate(template_edges, cell_crop, cv2.TM_CCOEFF_NORMED)
        _, max_val, _, _ = cv2.minMaxLoc(res)
        
        if max_val > best_score:
            best_score = max_val
            best_char = char
            
    return best_char, best_score

def solve_round_image(img_bytes):
    """Xử lý phân tách ảnh lớn 1024x1024 thành 16 ô grid 256x256"""
    nparr = np.frombuffer(img_bytes, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_GRAYSCALE)
    
    ans = ""
    for r_idx in range(4):
        for c_idx in range(4):
            y1 = r_idx * 256
            y2 = y1 + 256
            x1 = c_idx * 256
            x2 = x1 + 256
            
            cell_img = img[y1:y2, x1:x2]
            char, _ = solve_cell(cell_img, period=PERIOD)
            ans += char
            
    return ans

def main():
    r = remote(HOST, PORT)
    
    # Nhận và gửi Team token
    r.recvuntil(b"Team token:")
    r.sendline(TOKEN.encode())
    
    # Nhận menu chính và chọn play
    r.recvuntil(b"Choice:")
    r.sendline(b"2")
    
    for round_idx in range(1, 101):
        print(f"\n--- [Round {round_idx}/100] ---")
        
        # Nhận dữ liệu của round
        round_data = r.recvuntil(PROMPT_DELIMITER).decode('utf-8', errors='ignore')
        
        # Trích xuất Base85
        lines = round_data.split('\n')
        base85_str = ""
        for line in lines:
            line_strip = line.strip()
            if not line_strip or "round" in line_strip.lower() or "answer" in line_strip.lower():
                continue
            if len(line_strip) > 20 and ' ' not in line_strip:
                base85_str += line_strip
        
        if not base85_str:
            non_empty_lines = [l.strip() for l in lines if l.strip()]
            if non_empty_lines:
                base85_str = max(non_empty_lines, key=len)
        
        print(f"[*] Đã nhận chuỗi Base85 (Độ dài: {len(base85_str)} ký tự)")
        
        # Giải mã Base85 sang bytes ảnh
        try:
            try:
                img_bytes = base64.b85decode(base85_str.encode('utf-8'))
            except Exception:
                img_bytes = base64.a85decode(base85_str.encode('utf-8'))
        except Exception as e:
            print(f"[-] Lỗi giải mã Base85: {e}")
            break
            
        # Giải mã ký tự ẩn
        try:
            result_text = solve_round_image(img_bytes)
            print(f"[+] Nhận diện tự động: '{result_text}'")
            
            # Gửi đáp án
            r.sendline(result_text.encode('utf-8'))
        except Exception as e:
            print(f"[-] Lỗi trong quá trình xử lý/gửi: {e}")
            break
            
    r.interactive()

if __name__ == '__main__':
    main()