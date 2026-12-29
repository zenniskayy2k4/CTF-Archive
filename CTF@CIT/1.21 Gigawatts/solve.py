import string

def parse_kryoflux(filename):
    with open(filename, 'rb') as f:
        data = f.read()

    idx = 0
    hc_list =[]
    
    # Bỏ qua các header OOB và lọc ra giá trị từ thông (Flux)
    while idx < len(data):
        b = data[idx]
        if b >= 0x0E: # Các byte >= 0x0E là giá trị thời gian flux
            # Chia cho 48 để quy đổi số tick thành độ dài Half-cell (2µs)
            hc_list.append(round(b / 48.0))
            idx += 1
        elif b == 0x0D: # Header OOB
            if idx + 3 < len(data):
                sz = data[idx+2] | (data[idx+3] << 8)
                idx += 4 + sz
            else: break
        elif b == 0x09 or b == 0x0C: # Overflow bytes (hiếm gặp trong MFM chuẩn)
            idx += 3
        elif b == 0x0B:
            idx += 5
        else:
            idx += 1
            
    return hc_list

def decode_mfm():
    print("[*] Đang đọc và phân tích luồng Kryoflux RAW...")
    hc_list = parse_kryoflux("output.bin")
    
    # Khôi phục chuỗi xung nhịp (1 là có thay đổi từ tính, 0 là không)
    pulses =[]
    for hc in hc_list:
        if hc > 0:
            pulses.extend([0] * (hc - 1))
            pulses.append(1)
            
    print(f"[*] Đã trích xuất {len(pulses)} bit xung (pulses).")
    print("[*] Đang giải mã MFM thành ASCII...\n")
    
    results = set()
    
    # Mã hóa MFM xen kẽ Clock bit và Data bit, nên ta thử 2 pha (chẵn/lẻ)
    for phase in range(2):
        data_bits = pulses[phase::2]
        
        # Thử 8 độ lệch (alignment) để tìm đúng ranh giới của 1 byte (8 bits)
        for align in range(8):
            bytes_array = bytearray()
            for i in range(align, len(data_bits) - 7, 8):
                b = 0
                for j in range(8): # Dữ liệu ổ đĩa là MSB First
                    b = (b << 1) | data_bits[i+j]
                bytes_array.append(b)
            
            # Lọc chỉ lấy các ký tự ASCII có thể đọc được
            text = ""
            for b in bytes_array:
                if 32 <= b <= 126:
                    text += chr(b)
                else:
                    text += "\n"
            
            # Tìm các chuỗi dài liên tục
            for line in text.split("\n"):
                line = line.strip()
                if len(line) >= 8:
                    results.add(line)

    print("================ KẾT QUẢ ==================")
    found = False
    for line in sorted(results, key=len, reverse=True):
        # Bộ lọc ưu tiên tìm Flag CTF
        if "CIT" in line.lower() or "{" in line:
            print(f"Flag: {line}")
            found = True
            
    # Nếu không tìm ra mác Flag rõ ràng, in ra các chuỗi dài nhất có thể là cờ giấu dạng khác
    if not found:
        print("Không thấy format Flag thông thường. Dưới đây là các chuỗi Text ẩn trong track:\n")
        for line in sorted(results, key=len, reverse=True)[:15]:
            print(" ->", line)

if __name__ == "__main__":
    decode_mfm()