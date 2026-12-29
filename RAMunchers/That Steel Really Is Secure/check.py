import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.number import long_to_bytes
from z3 import *

p = 148982911401264734500617017580518449923542719532318121475997727602675813514863
ct = bytes.fromhex("b38f2fff98dd083d5c3e6a3ef27c1e7dddc907fdaabcbb157ebd53fe26e44e9dd39fd749182db574be1ce6b2b2da20b5")
iv = bytes.fromhex("b1ebac6f48783e260c5a7c8768c86122")

messages = [
    b"CEO report for steelsecure.ai 2026",
    b"gibson stocks. +3000%",
    b"Junior dev stocks. -40%",
    b"This time, our encryption scheme works 100%!",
    b"Remember to fire junior dev 1 before next earning call",
    b"Maybe even junior dev 2...."
]

sigs = [
    (55186319803526665457621446837848338549443014439282945268028278919122026511922, 4347530123833677380082686544514469622180080120901130749580431124807),
    (124893481061195646262318656782371890589877073947516713412897028511761199367107, 18642392171079017840151292310546946039643856158728294470775937409618),
    (54849911895406225982686510866714495816624328443253959990195670305484612520764, 20673247939537846342100228355540602368162504090112024731773221007840),
    (1681629804494672848290992724827020326513182040465498959024055969906663061524, 4498036740909481833747949352966032375341833202919691964444306144752),
    (63893796764851236540467391829999130102972179614383027718574045769206495423694, 22304902881068152623813197201196452701769756345513122429710223002646)
]

q = p - 1
P_vals = [int.from_bytes(pad(m, 32)[::-1][:32], 'big') for m in messages]

solver = Solver()

# Biểu diễn OTP dưới dạng 256 biến số nguyên (0 hoặc 1)
b = [Int(f'b_{j}') for j in range(256)]
for j in range(256):
    solver.add(b[j] >= 0, b[j] <= 1)

x = Int('x')
solver.add(x >= 0, x < q)

# Chỉ cần 5 phương trình là đủ dữ kiện và chạy cực nhanh
for i in range(5):
    P_bits = [(P_vals[i] >> j) & 1 for j in range(256)]
    
    # K_i = OTP ^ P_i (Tuyến tính hóa 100%)
    K_i = Sum([ (1 - 2*P_bits[j]) * (2**j) * b[j] + P_bits[j] * (2**j) for j in range(256) ])
    
    # Xử lý sai số ẩn: K_i lớn hơn p nên k_reduced = K_i - m_i * p
    m_i = Int(f'm_{i}')
    solver.add(m_i >= 0, m_i <= 7)
    
    K_i_reduced = K_i - m_i * p
    solver.add(K_i_reduced >= 0, K_i_reduced < p)
    
    # k_reduced - x * e = s (mod q)
    k_div = Int(f'k_div_{i}')
    solver.add(K_i_reduced - x * sigs[i][1] == sigs[i][0] + k_div * q)

print("[*] Đang giải hệ LIA bằng Z3 (Sẽ mất chưa tới 1 giây)...")
if solver.check() == sat:
    model = solver.model()
    x_val = model[x].as_long()
    print(f"[+] Tìm thấy Private Key x = {x_val}")
    
    # Giải mã AES để lấy Flag
    key = hashlib.sha224(long_to_bytes(x_val)).digest()[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    try:
        flag = unpad(cipher.decrypt(ct), 16).decode()
        print(f"\n[+] FLAG: {flag}")
    except Exception as e:
        print(f"[-] Có lỗi khi giải mã AES: {e}")
else:
    print("[-] Không tìm thấy nghiệm. Hãy kiểm tra lại dữ liệu đầu vào.")