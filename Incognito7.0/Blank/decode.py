import sys

def ultimate_decoder():
    with open('blank.txt', 'rb') as f:
        data = f.read()

    print("[*] Đang quét toàn bộ các lớp giấu tin nhị phân và ASCII Shift...")

    # Trích xuất toàn bộ khoảng trắng và Tab
    spaces_tabs =[b for b in data if b in (32, 9)]
    
    # Duyệt qua 2 trường hợp: Space=0/Tab=1 hoặc Space=1/Tab=0
    for space_bit, tab_bit in [('0', '1'), ('1', '0')]:
        bits = "".join([space_bit if b == 32 else tab_bit for b in spaces_tabs])
        
        # Thử cắt bỏ từ 0 đến 12 bit đầu tiên (Để xử lý 11 dấu cách rác ở đầu)
        for offset in range(12):
            aligned = bits[offset:]
            
            # Giải mã theo chuẩn 8-bit
            text8 = ""
            for i in range(0, len(aligned) - 7, 8):
                text8 += chr(int(aligned[i:i+8], 2))
                
            # Giải mã theo chuẩn 7-bit
            text7 = ""
            for i in range(0, len(aligned) - 6, 7):
                text7 += chr(int(aligned[i:i+7], 2))

            # Quét tìm flag với phép dịch chuyển (Shift) ASCII từ -20 đến +20
            for text in [text8, text7]:
                if not text: continue
                for shift in range(-20, 21):
                    shifted = "".join([chr((ord(c) + shift) % 256) for c in text])
                    
                    if "IIITL{" in shifted:
                        print(f"\n[+] BINGO! TÌM THẤY FLAG Ở DỮ LIỆU NHỊ PHÂN!")
                        print(f"[-] Cấu hình: Space={space_bit}, Tab={tab_bit}, Bỏ {offset} bit đầu, Dịch ASCII: {shift}")
                        idx = shifted.find("IIITL{")
                        end_idx = shifted.find("}", idx)
                        if end_idx != -1:
                            print(f"\n=> FLAG HOÀN CHỈNH: {shifted[idx:end_idx+1]}")
                        else:
                            print(f"\n=> FLAG (Một phần): {shifted[idx:idx+50]}")
                        return

    print("[*] Không tìm thấy bằng dịch bit nhị phân. Đang kiểm tra logic đếm khoảng trắng...")
    
    # Quét theo số lượng khoảng trắng trên các dòng có dấu #
    lines = data.split(b'\n')
    for shift in range(-20, 21):
        flag = ""
        for line in lines:
            if b'#' in line:
                count = sum(1 for b in line if b in (32, 9))
                if count > 0:
                    flag += chr((count + shift) % 256)
        if "IIITL{" in flag:
            print(f"\n[+] BINGO! TÌM THẤY FLAG BẰNG CÁCH ĐẾM KHOẢNG TRẮNG!")
            idx = flag.find("IIITL{")
            end_idx = flag.find("}", idx)
            print(f"=> FLAG: {flag[idx:end_idx+1]}")
            return

    print("\n[-] Script đã cạn kiệt các phương án nhị phân. Bài này chắc chắn 100% phải dùng Stegsnow (với lệnh đúng ở trên).")

ultimate_decoder()