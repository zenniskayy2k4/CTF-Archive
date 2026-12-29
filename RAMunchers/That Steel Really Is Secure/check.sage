from Crypto.Util.Padding import pad, unpad
from Crypto.Util.number import bytes_to_long, long_to_bytes, inverse
from Crypto.Cipher import AES
from hashlib import sha224
import operator

p = 148982911401264734500617017580518449923542719532318121475997727602675813514863
g = 2
y = 80755233471743924192344431776843570392154682022051277622078313458786622109745
q = (p - 1) // 2

messages =[
    b'CEO report for steelsecure.ai 2026',
    b'gibson stocks. +3000%',
    b'Junior dev stocks. -40%',
    b'This time, our encryption scheme works 100%!',
    b'Remember to fire junior dev 1 before next earning call',
    b'Maybe even junior dev 2....'
]

sigs =[
    (55186319803526665457621446837848338549443014439282945268028278919122026511922, 4347530123833677380082686544514469622180080120901130749580431124807),
    (124893481061195646262318656782371890589877073947516713412897028511761199367107, 18642392171079017840151292310546946039643856158728294470775937409618),
    (54849911895406225982686510866714495816624328443253959990195670305484612520764, 20673247939537846342100228355540602368162504090112024731773221007840),
    (1681629804494672848290992724827020326513182040465498959024055969906663061524, 4498036740909481833747949352966032375341833202919691964444306144752),
    (63893796764851236540467391829999130102972179614383027718574045769206495423694, 22304902881068152623813197201196452701769756345513122429710223002646),
    (62831618333113248699390920668792703739905134831185369808782998618008681416845, 6157694344606896613712117058222901733796772525980298403133658746755)
]

ct = bytes.fromhex('b38f2fff98dd083d5c3e6a3ef27c1e7dddc907fdaabcbb157ebd53fe26e44e9dd39fd749182db574be1ce6b2b2da20b5')
iv = bytes.fromhex('b1ebac6f48783e260c5a7c8768c86122')

print("[*] Analyzing messages and extracting constants...")
b_bits = []
B_vals =[]
for msg in messages:
    padded = pad(msg, 32)
    B_i = padded[::-1][:32]
    B_vals.append(B_i)
    C_i = bytes_to_long(B_i)
    b_bits.append([(C_i >> m) & 1 for m in range(256)])

print("[*] Constructing flawless theoretical algebra...")
e_0 = sigs[0][1]
s_0 = sigs[0][0]

W = [[0]*256 for _ in range(6)]
X = [0]*6
Y = [0]*6
C = [0]*6

K_const_76 = (1 << 256) - 77

for i in range(1, 6):
    e_i = sigs[i][1]
    s_i = sigs[i][0]
    
    X[i] = (-2 * e_0) % (p - 1)
    Y[i] = (2 * e_i) % (p - 1)
    C[i] = (K_const_76 * (e_0 - e_i) - 2 * e_0 * s_i + 2 * e_i * s_0) % (p - 1)
    
    for m in range(256):
        A_0 = ((1 << m) * (1 - 2 * b_bits[0][m]))
        A_i = ((1 << m) * (1 - 2 * b_bits[i][m]))
        W[i][m] = (e_0 * A_i - e_i * A_0) % (p - 1)

print("[*] Building the symmetric subset-sum lattice (Dimension 268)...")
K = 2**200
M = Matrix(ZZ, 268, 268)

for m in range(256):
    M[m, m] = 38
    for i in range(1, 6):
        M[m, 263 + i - 1] = K * W[i][m]

for j in range(6):
    M[256 + j, 256 + j] = 1

for i in range(1, 6):
    M[256, 263 + i - 1] = K * Y[i]      
    M[256 + i, 263 + i - 1] = K * X[i]  

M[262, 262] = 38
for i in range(1, 6):
    M[262, 263 + i - 1] = K * C[i]

for i in range(1, 6):
    M[263 + i - 1, 263 + i - 1] = K * (p - 1)

def test_candidates(matrix):
    for row in matrix:
        if row[262] != 0:
            z = row[:256]
            if row[262] < 0:
                z = [-x for x in z]
            
            otp_bits = [1 if x > 0 else 0 for x in z]
            otp_int = sum(otp_bits[m] * (1 << m) for m in range(256))
            otp_test = long_to_bytes(otp_int, 32)
            
            # [HOTFIX] Sử dụng operator.xor để by-pass cơ chế tiền biên dịch luỹ thừa của SageMath!
            k_orig = operator.xor(bytes_to_long(B_vals[0]), otp_int)
            k_val = k_orig % p
            
            try:
                e_inv = inverse(sigs[0][1], q)
                x_q = ((k_val - sigs[0][0]) * e_inv) % q
                
                if pow(g, int(x_q), p) == y:
                    return otp_test, int(x_q)
                if pow(g, int(x_q + q), p) == y:
                    return otp_test, int(x_q + q)
            except Exception:
                continue
    return None, None

print("[*] Running LLL lattice reduction... (This will take a few seconds)")
red = M.LLL()
otp_found, x_found = test_candidates(red)

if not otp_found:
    for blk in [20, 30, 40]:
        print(f"[-] LLL optimization missed. Upgrading to BKZ-{blk}...")
        red = M.BKZ(block_size=blk)
        otp_found, x_found = test_candidates(red)
        if otp_found:
            break

if otp_found:
    print(f"\n[+] OTP perfectly recovered: {otp_found.hex()}")
    print(f"[+] Private key 'x' found: {x_found}")
    
    key = sha224(long_to_bytes(x_found)).digest()[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = cipher.decrypt(ct)
    flag = unpad(pt, 16).decode()
    
    print(f"\n[💎] Flag: {flag}")
else:
    print("\n[-] Critical Failure. No valid shortest vectors mapped.")