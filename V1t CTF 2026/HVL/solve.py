import re

def scan_whole_file(file_path):
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()
    
    # 1. Quét Variation Selectors (Kỹ thuật giấu tin đã tìm thấy ở dòng 33)
    vs_decoded = []
    for char in content:
        cp = ord(char)
        if 0xFE00 <= cp <= 0xFE0F:
            vs_decoded.append(chr(cp - 0xFE00))
        elif 0xE0100 <= cp <= 0xE01EF:
            vs_decoded.append(chr((cp - 0xE0100) + 16))
    
    # 2. Quét Zero-Width characters (Kỹ thuật giấu tin nhị phân bằng khoảng trắng ẩn)
    # Ví dụ: U+200B = '0', U+200C = '1'
    zw_chars = {
        '\u200b': '0',  # Zero-width space
        '\u200c': '1',  # Zero-width non-joiner
        '\u200d': ' ',  # Zero-width joiner (khoảng cách)
        '\ufeff': 'BOM'
    }
    zw_pattern = re.compile(r'[\u200b\u200c\u200d\ufeff]+')
    zw_matches = zw_pattern.findall(content)
    
    print("=== KẾT QUẢ QUÉT VARIATION SELECTORS ===")
    decoded_str = "".join(vs_decoded)
    if decoded_str:
        print("Chuỗi giải mã được:", decoded_str)
    else:
        print("Không tìm thấy ký tự Variation Selectors ẩn.")
        
    print("\n=== KẾT QUẢ QUÉT ZERO-WIDTH (KÝ TỰ ẨN KHÔNG ĐỘ RỘNG) ===")
    if zw_matches:
        print(f"Tìm thấy {len(zw_matches)} chuỗi ký tự ẩn.")
        for i, match in enumerate(zw_matches):
            binary_repr = "".join([zw_chars.get(c, '?') for c in match])
            print(f"Chuỗi {i+1}: {binary_repr}")
    else:
        print("Không tìm thấy ký tự Zero-Width ẩn.")

# Đường dẫn đến file HTML của bạn
scan_whole_file("index.html")