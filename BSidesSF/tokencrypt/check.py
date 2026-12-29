import tiktoken
from tokencrypt import (
    _c_encrypt, _c_decrypt, _mat_inv_rows, MASK24
)

plaintexts = list(range(100000, 100032)) # 32 tokens bạn đã query
ciphertexts = [13172550, 11227079, 4109210, 4603027, 15564266, 9126184, 9930588, 7556294, 16612218, 14133489, 7024907, 13884058, 1377690, 2309377, 3346218, 13267120, 14021859, 13706140, 12441036, 9157985, 6509029, 5093036, 2400288, 1745484, 16711907, 15916563, 4482557, 11521121, 498890, 7200051, 8182146, 4219112]
encrypted_flag = [9552343, 2978140, 15653193, 2098538, 10236285, 108735, 837949, 15223011, 10745581, 8947989, 12210678, 3801700, 4305212]

def solve():
    print("[*] Đang brute-force khóa s (tối đa 65536 vòng)...")
    found_s = None
    found_basis = None

    # Khởi tạo thuật toán Gauss-Jordan trên GF(2) để lọc s
    for s in range(65536):
        x = [_c_encrypt(p, s, 16) for p in plaintexts]
        basis = [None] * 24
        valid = True

        for i in range(1, len(plaintexts)):
            dx = x[i] ^ x[0]
            dy = ciphertexts[i] ^ ciphertexts[0]

            for j in range(24):
                if (dx >> j) & 1:
                    if basis[j] is None:
                        basis[j] = (dx, dy)
                        break
                    else:
                        dx ^= basis[j][0]
                        dy ^= basis[j][1]

            if dx == 0 and dy != 0:
                valid = False
                break

        # Nếu hợp lệ và matrix đủ rank (24 chiều)
        if valid and sum(1 for b in basis if b is not None) == 24:
            found_s = s
            found_basis = basis
            break

    if found_s is None:
        print("[-] Không tìm thấy s! Hãy kiểm tra lại mảng dữ liệu đầu vào.")
        return

    print(f"[+] Bingo! Tìm thấy Feistel key: s = {found_s}")

    # 2. Khôi phục ma trận M và b từ cơ sở (basis)
    def eval_M(v, basis):
        out = 0
        for j in range(24):
            if (v >> j) & 1:
                v ^= basis[j][0]
                out ^= basis[j][1]
        return out

    M_cols = [eval_M(1 << k, found_basis) for k in range(24)]
    m_rows = [0] * 24
    for r in range(24):
        row_val = 0
        for c_idx in range(24):
            if (M_cols[c_idx] >> r) & 1:
                row_val |= (1 << c_idx)
        m_rows[r] = row_val

    b24 = ciphertexts[0] ^ eval_M(_c_encrypt(plaintexts[0], found_s, 16), found_basis)
    print(f"[+] Khôi phục thành công Affine layer offset: b24 = {b24}")

    # 3. Viết hàm giải mã cho Paranoid mode (1024 rounds)
    minv_rows = _mat_inv_rows(m_rows)

    def mat_mul(rows, val):
        val &= MASK24
        y = 0
        for i, rowmask in enumerate(rows):
            # Tính chẵn lẻ của (rowmask AND val)
            parity = (rowmask & val).bit_count() & 1
            y |= parity << i
        return y & MASK24

    def decrypt_token(ct, rounds=1024):
        y = ct & MASK24
        chunks = rounds // 16
        for c in reversed(range(chunks)):
            # Inverse Affine layer
            z = mat_mul(minv_rows, (y ^ b24) & MASK24) & MASK24
            # Inverse Feistel chunk
            y = _c_decrypt(z, found_s, 16) ^ c
        return y

    print("[*] Đang giải mã Flag...")
    flag_tokens = [decrypt_token(ct, rounds=1024) for ct in encrypted_flag]
    print(f"[+] Token mảng ID gốc: {flag_tokens}")

    # 4. Decode từ Token ID sang Text (Thường dùng tiktoken cho AI)
    try:
        enc = tiktoken.get_encoding("cl100k_base") # GPT-4 tokenizer standard
        flag = enc.decode(flag_tokens)
        print(f"[+] 🚩 FLAG LÀ: {flag}")
    except Exception as e:
        print("[-] Lỗi Decode text, có thể cần thử bảng mã (o200k_base) hoặc decode thủ công ASCII.")

if __name__ == "__main__":
    solve()