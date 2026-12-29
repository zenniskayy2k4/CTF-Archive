import sys
from Crypto.Util.number import long_to_bytes

# Tăng giới hạn chữ số của Python lên 1 triệu
sys.set_int_max_str_digits(1000000)

def main():
    print("[*] Đang đọc dữ liệu từ file data.txt...")
    try:
        with open("data.txt", "r") as f:
            text = f.read()
            
        N_str = text.split('N =')[1].split('e =')[0].strip().replace('\\', '')
        e_str = text.split('e =')[1].split('ct =')[0].strip().replace('\\', '')
        ct_str = text.split('ct =')[1].strip().replace('\\', '')
        
        N = int(N_str)
        e = int(e_str)
        ct = int(ct_str)
        print(f"[+] Đã load thành công N (Độ dài: {len(str(N))} chữ số).")
        
    except Exception as err:
        print(f"[-] Lỗi khi đọc file: {err}")
        return

    print("[*] Khởi động Wiener's Attack (Phiên bản Multi-Prime - Bỏ qua rào cản bậc 2)...")
    
    # Khởi tạo các giá trị cho thuật toán Liên phân số (Continued Fractions)
    n0, n1 = 0, 1
    d0, d1 = 1, 0
    e_tmp, n_tmp = e, N
    
    count = 0
    while n_tmp != 0:
        q = e_tmp // n_tmp
        e_tmp, n_tmp = n_tmp, e_tmp % n_tmp
        
        n_next = n0 + q * n1
        d_next = d0 + q * d1
        
        n0, n1 = n1, n_next
        d0, d1 = d1, d_next
        
        k, d = n1, d1
        count += 1
        
        # Mẫu số d không thể là số chẵn trong RSA, và tử số k phải > 0
        if k == 0 or d % 2 == 0:
            continue
            
        # Điều kiện toán học cốt lõi: e*d - 1 phải chia hết cho k
        if (e * d - 1) % k == 0:
            print(f"[+] Bắt được ứng viên d tiềm năng ở giản phân thứ {count}!")
            print(f"[*] Đang thử giải mã với d = {d} ...")
            
            try:
                # Giải mã trực tiếp
                m = pow(ct, d, N)
                flag = long_to_bytes(m)
                
                # Kiểm tra xem bản rõ có chứa prefix SK-CERT{ không
                if b"SK-CERT{" in flag:
                    print(f"\n[+] BINGO!!! Đã xuyên thủng Multi-Prime RSA!")
                    print(f"[+] FLAG: {flag.decode('utf-8', errors='ignore')}")
                    return
                else:
                    print("[-] d này không cho ra Flag hợp lệ, tiếp tục phân tích...")
            except Exception as e_test:
                print(f"[-] Lỗi khi giải mã thử: {e_test}")

    print("\n[-] Vẫn không tìm thấy. Có thể cần chạy thuật toán Boneh-Durfee (yêu cầu SageMath).")

if __name__ == "__main__":
    main()