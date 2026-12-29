import requests
import re

from PIL import Image
from pyzbar.pyzbar import decode

url = "https://stomachbug.umbccd.net"
output_file = "bucket.png"

print("[*] Bắt đầu mang xô đi hứng đúng 162 dòng (lít) dữ liệu...")

try:
    with requests.get(url, stream=True) as r:
        with open(output_file, "wb") as f:
            chunk_count = 0
            hex_data_full = ""
            
            for line in r.iter_lines():
                if line:
                    line_str = line.decode('utf-8', errors='ignore')
                    
                    # Lọc bỏ vết bẩn CHARGEN (chỉ lấy dòng chuẩn có dạng |000|)
                    if line_str.startswith('|'):
                        parts = line_str.split('|')
                        if len(parts) >= 3:
                            hex_chunk = parts[2].strip()
                            clean_hex = re.sub(r'[^0-9a-fA-F]', '', hex_chunk)
                            hex_data_full += clean_hex
                            
                            chunk_count += 1
                            print(f"[+] Đã hứng: {chunk_count}/162", end='\r')
                            
                            # Đã đầy xô 162 lít -> Dừng lại ngay lập tức!
                            if chunk_count == 162:
                                print("\n[!] Đã đầy xô 162 lít! Đang đóng file...")
                                f.write(bytes.fromhex(hex_data_full))
                                break
except Exception as e:
    print(f"\n[-] Lỗi: {e}")

print(f"[*] Xong! Đã lưu thành {output_file}.")

print("[*] Đang giải mã QR và sửa lỗi bảng mã UTF-8...")
try:
    img = Image.open('bucket.png')
    result = decode(img)

    if result:
        data = result[0].data
        
        # ĐÂY LÀ DÒNG QUAN TRỌNG NHẤT: 
        # Đảo ngược quá trình tự động hóa UTF-8 của thư viện để lấy lại pixel gốc
        raw_binary = data.decode('utf-8').encode('latin-1')

        # Ghi thẳng ra ảnh, KHÔNG CẦN phải cắt ghép Header gì nữa vì ảnh đã hoàn hảo!
        with open('flag.png', 'wb') as f:
            f.write(raw_binary)
            
        print("File flag.png đã được tạo!")
    else:
        print("[-] Không đọc được mã QR.")
except Exception as e:
    print(f"[-] Lỗi: {e}")