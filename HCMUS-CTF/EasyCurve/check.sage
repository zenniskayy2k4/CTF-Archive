import hashlib
from Crypto.Cipher import AES

# Các thông số được cho từ output.txt
N = 2963165758250530878529883887579711437094064583945416055057163518787823793211522394720197072824707181434005194258484916736169182165947818454671493665435229813204218454322556006236596559086527793019066910609307711494187745179115361806670884871
P = 19513429963028943302877290751686852744024434094808337233097306550581712538079493637750812575487988877374804431737143112210692125971464957436957225949105667495060886687957981082918850339397699758625054925569241512441049373006285827359978453788601
j_iso = 691367025832336926039908637347030693212694748752413512283072061022794879984425544818894329913455616537101994223378133614569191085132158984069204073381660613069608033123234599092754502354281087391559470066974991587919176054051906096129156044379
ciphertext = bytes.fromhex('1771381726feb53a5db4f17a24ecbe0cbc5898d4695aaa008c75a260983ccfec939e5335fe0738500092aaa87d7adc37')
tag = bytes.fromhex('0709135537a34a8dbe8f88af039fa714')
nonce = bytes.fromhex('fd72910e5ad44b7715eacbc1c0229fcb')

# Thiết lập trường hữu hạn Fp và đa thức bậc 3
Fp = GF(P)
R.<x> = PolynomialRing(Fp)

# Hệ số của đa thức X^3 + C*N*X^2 + 768*N^2*X - 4096*N^3 = 0
C = (Fp(j_iso) - 768) / 16
f = x^3 + C * N * x^2 + 768 * N^2 * x - 4096 * N^3

print("[+] Đang tìm nghiệm của phương trình (tìm X = (p+q)^2)...")
roots = f.roots()

for root, _ in roots:
    X_val = int(root)
    
    # Tính S = p+q
    S = Integer(X_val).isqrt()
    
    # Kiểm tra căn bậc hai có chính xác (nguyên) không
    if S^2 == X_val:
        print(f"[+] Đã tìm thấy S = p + q = {S}")
        
        # Giải mã AES-GCM
        key = hashlib.sha256(str(S).encode()).digest()
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        try:
            flag = cipher.decrypt_and_verify(ciphertext, tag)
            print(f"[!] Flag: {flag.decode()}")
            break
        except ValueError:
            pass