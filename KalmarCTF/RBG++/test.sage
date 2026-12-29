# solve_phase4_hunter.sage
N = 16167885915193478051793877611486619241886473426863252783094589654879500659067740377062272392685930800102844215704528436693321982169968535528301909521740422063158802614037675785775081053858036967400526899115004867166488372889
S = [
    23524356627767287626245212608188456486510486842884944774388457118524878337010325280806281200006513760569554973350027623280980530389685273358299240165163348831178950906369654270836363037734464763165971796940465525441254094362,
    20417144512792463288144454294819320198675053687066876812066787608526065186517106068771714888222417207180901619094929565058749740851992567962732918068890150032710566113874561398162760409944385995695085324172030092973190257577,
    10520424976309587244912110505341168843522648629096918766553735784501443210882592550479277468613423963705805659813405742198752350482717828219056306550361834962704972988508557816667577007199850461049600946454322911178025895814
]

print("[*] Khởi tạo Vành đa thức...")
P.<x, A, B> = PolynomialRing(Zmod(N))
PR_B.<b_var> = PolynomialRing(Zmod(N))

def strip_monomials(poly):
    if poly == 0: return poly
    terms = poly.dict()
    if not terms: return poly
    min_a = min([k[1] for k in terms.keys()])
    min_b = min([k[2] for k in terms.keys()])
    if min_a == 0 and min_b == 0: return poly
    new_dict = {(k[0], k[1]-min_a, k[2]-min_b): v for k, v in terms.items()}
    return poly.parent()(new_dict)

def get_R_AB(S_curr, S_next, k1, k2, k3):
    P1 = x^3 * A * B^k1 + x - S_curr
    c2 = S_curr - x
    c3 = c2^3 * A * B^k2
    P2 = c3^3 * A * B^k3 + c3 - S_next
    return strip_monomials(P1.sylvester_matrix(P2, x).determinant())

def resultant_eliminate_A(R1, R2):
    return strip_monomials(R1.sylvester_matrix(R2, A).determinant())

print("[*] Khởi động máy quét Matrix (Sẽ tốn thời gian, cắm máy pha cafe thôi)...")

# Cache lại các R_AB để tránh tính toán lại
cache_R1 = {}
for k1 in range(3):
    for k2 in range(3):
        for k3 in range(3):
            cache_R1[(k1,k2,k3)] = get_R_AB(S[0], S[1], k1, k2, k3)

cache_R2 = {}
for k3 in range(3):
    for k4 in range(3):
        for k5 in range(3):
            cache_R2[(k3,k4,k5)] = get_R_AB(S[1], S[2], k3, k4, k5)

print("[+] Đã cache xong R1 và R2. Bắt đầu ép nghiệm A...")

for k3 in range(3):
    for k1 in range(3):
        for k2 in range(3):
            R1_AB = cache_R1[(k1,k2,k3)]
            
            for k4 in range(3):
                for k5 in range(3):
                    R2_AB = cache_R2[(k3,k4,k5)]
                    
                    try:
                        T1_poly = resultant_eliminate_A(R1_AB, R2_AB)
                        T1_B = PR_B(T1_poly(x=0, A=0, B=b_var))
                        
                        if T1_B != 0 and T1_B.degree() > 0:
                            print(f"\n[BINGO] Bắt được nhánh tiềm năng!")
                            print(f"[-] k = ({k1}, {k2}, {k3}, {k4}, {k5})")
                            print(f"[-] Bậc của T1_B: {T1_B.degree()}")
                            # Nếu lấy được bậc 1, in luôn B
                            if T1_B.degree() == 1:
                                val_B = -T1_B.coefficients(sparse=False)[0] / T1_B.coefficients(sparse=False)[1]
                                print(f"[$$$] TÌM THẤY B: {val_B}")
                                import sys; sys.exit(0)
                    except Exception as e:
                        continue # Bỏ qua nếu ma trận bị suy biến bất ngờ