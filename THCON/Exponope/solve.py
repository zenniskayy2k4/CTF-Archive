import gmpy2
from Crypto.Util.number import long_to_bytes

# Dán N và cyphertext từ đề bài vào đây
N = 0x6361956d13a35165056e1d17a7823cff3579b81964bef82da624425f15722a8dbd15ecbf0fbcaa3a386eb42af26994377d8c77d5fc80fc351186441429ea563a365304d6832a3ac2c5ff911684abe3f6a531da92260a6ed856e543ed723c20124d368699c7b95b3c46927d3ead9123ea6f6950f19090318d98e0a499535b9f2f20fe08a9998c65346e44b3c2b86adf952282816d7daeb5823e0c3ac7a732d7a28deaf934bdc8de1f6a598eaf7d1a6942590da278c7f72f2183593b6ca48aae09efd4acf9b2e4d768ea37388356e913f0142392dbd5c4ccd484ee09fbf67e9f279601fe18eba58fdc7e2b9a8328dcb50fca38a7e8da894b65521b07fb89d3d25d
C = 0xfd7d893b965ca58d3e19e07e85f95b440b3e66245a14ad601c8aeae7b139b3d044ec05e9bd4e1ba9a9f2603d4d12bbd343068e55d454417a9ef0dd4d8c8deb717de0c538ca56524ce3e0adee6542d5b710ca6359510d05b9e04fd49adf8f2cf63a7eda6d69b6a59982311801e48c6a5a0154c5bc206dcf7315441d838859871a444cd81c4836b660f26a5e69a7702d8d

def solve():
    # --- Bước 1: Thử các số mũ e nhỏ khác (trường hợp M^e < N) ---
    for e in range(2, 20):
        M, is_exact = gmpy2.iroot(C, e)
        if is_exact:
            print(f"[+] Thành công! Tìm thấy không cần k với e = {e}")
            try:
                print("Flag:", long_to_bytes(M).decode())
            except Exception as ex:
                print("Lỗi chuyển đổi chuỗi:", ex)
            return

    # --- Bước 2: Thử Brute-force k (trường hợp M^e > N) ---
    # Ta sẽ thử với e=3 trước vì đây là trường hợp phổ biến nhất của dạng này
    e = 3
    print(f"\n[*] Đang thử brute-force k với e = {e} (có thể mất vài chục giây)...")
    
    # Quét qua 500,000 giá trị k (bạn có thể tăng số này lên nếu cần)
    for k in range(1, 500000):
        val = C + k * N
        M, is_exact = gmpy2.iroot(val, e)
        
        if is_exact:
            print(f"\n[+] BINGO! Thành công với e = {e}, k = {k}")
            try:
                # Bỏ qua các byte nhiễu (padding bytes nếu có) để in ra flag
                flag_bytes = long_to_bytes(M)
                print("Flag thô (Raw Bytes):", flag_bytes)
                
                # Cố gắng lọc ra đoạn text có THC{...}
                text = flag_bytes.decode('utf-8', errors='ignore')
                print("Đoạn text có thể đọc được:", text)
            except Exception as ex:
                print("Lỗi chuyển đổi:", ex)
            return
            
    print("[-] Thất bại. Vẫn không tìm thấy. Có lẽ bài toán sử dụng padding phức tạp hơn (ví dụ: RSA Stereotyped Messages / Coppersmith).")

solve()