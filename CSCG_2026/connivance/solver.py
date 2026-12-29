import hashlib

def solve():
    with open("romfs/dragonfly.bin", "rb") as f:
        dragonfly = f.read()

    # Tách file 256-byte thành 8 mã hash SHA-256 riêng biệt
    # Theo logic Append, mã Hash lần lặp cuối (bit 7) nằm ở đầu file
    H = [dragonfly[(7 - j)*32 : (8 - j)*32] for j in range(8)]

    # Kiểm tra loại dịch bit (Logical hay Arithmetic)
    is_signed = False
    if hashlib.sha256(bytes([1] * 29)).digest() == H[7]:
        print("[+] Sanity check: Logical shift (Unsigned) - Chuẩn!")
    elif hashlib.sha256(bytes([0xFF] * 29)).digest() == H[7]:
        print("[+] Sanity check: Arithmetic shift (Signed)")
        is_signed = True
    else:
        print("[-] Sanity check failed! Thử kiểm tra lại file dragonfly.bin")

    prefix = b"dach2026{"
    suffix = b"}"
    
    # 19 ký tự cần tìm
    current_unknowns = [0] * 19

    # Quét ngược từ bit 6 về bit 0 (vì bit 7 mặc định là 1)
    for j in range(6, -1, -1):
        print(f"[*] Đang quét vét cạn tầng bit thứ {j}...")
        found = False
        
        # Tiền tính toán (Pre-calculate) các byte cố định để tối ưu tốc độ
        base_S_j = bytearray(29)
        for i in range(29):
            if i < 9:
                c = prefix[i]
            elif i == 28:
                c = suffix[0]
            else:
                continue
                
            val = (~c) & 0xFF
            if is_signed and (val & 0x80):
                val = (val - 0x100) >> j
            else:
                val = val >> j
            base_S_j[i] = val & 0xFF

        # Thử 2^19 trường hợp cho 19 bit hiện tại
        for guess in range(1 << 19):
            S_j = bytearray(base_S_j)
            for k in range(19):
                # Ghép bit đang đoán vào các bit đã biết
                c = current_unknowns[k] | (((guess >> k) & 1) << j)
                val = (~c) & 0xFF
                if is_signed and (val & 0x80):
                    val = (val - 0x100) >> j
                else:
                    val = val >> j
                S_j[9 + k] = val & 0xFF
                
            # Đối chiếu với mã Hash tương ứng
            if hashlib.sha256(S_j).digest() == H[j]:
                print(f"    -> Khớp Hash! Cấu trúc bit tìm thấy: {bin(guess)}")
                for k in range(19):
                    current_unknowns[k] |= (((guess >> k) & 1) << j)
                found = True
                break
                
        if not found:
            print(f"[-] Thất bại tại tầng {j}!")
            break

    flag = prefix + bytes(current_unknowns) + suffix
    print("\n[+] FLAG TÌM ĐƯỢC:", flag.decode('ascii'))

if __name__ == "__main__":
    solve()