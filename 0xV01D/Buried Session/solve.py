import base91
import zlib

# Chuỗi tinh khiết 100% được ghép lại từ lệnh strings ban đầu
s = r'b9oEwgJBDF2@%[PD+"F.ys3\q38A:9a:PUZZ/xy0OYtCga\mQ?U-3b]]4:'

print("[*] Đang giải mã chuỗi Base91 gốc (58 ký tự)...")
try:
    decoded = bytearray(base91.decode(s))
    print(f"[*] Giải mã thành công {len(decoded)} bytes.")
    print(f"[*] Raw Hex: {decoded.hex()}")
    
    # 1. In ra Text thuần túy (bỏ qua các byte mã hóa/nén làm crash terminal)
    text = decoded.decode('ascii', errors='ignore')
    print(f"\n[+] Dạng Text: {text}")
    
    if '0xV01D{' in text:
        print("\n[!] BINGO! ĐÃ TÌM THẤY FLAG TRONG TEXT!")
    
    # 2. Thử bung nén nếu Session này bị nén thêm một lớp Zlib
    try:
        decompressed = zlib.decompress(decoded)
        print(f"\n[+] Phát hiện dữ liệu nén Zlib!")
        print(f"[+] Dạng giải nén: {decompressed.decode('ascii', errors='ignore')}")
    except:
        pass

except Exception as e:
    print(f"[-] Lỗi: {e}")