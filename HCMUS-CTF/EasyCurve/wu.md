Đây là một thử thách CTF Cryptography cực kỳ thú vị liên quan đến Isogeny (Đồng luân) trên đường cong Elliptic. Điểm mấu chốt của bài này là bạn không cần phải phân tích nhân tử (factorize) tham số $N$, mà chỉ cần tìm được tổng $p + q$ thông qua các tính chất của hàm isogeny để giải mã.

Dưới đây là từng bước phân tích và script giải quyết bài toán:

### 1. Phân tích cấu trúc đường cong

Từ file `source.sage`, ta thấy đường cong Elliptic $E$ được khởi tạo trên trường hữu hạn $\mathbb{F}_P$ với các tham số:

* 
$a_2 = B - A = q - p$ 


* 
$a_4 = -A \times B = -pq = -N$ 



Tức là phương trình của đường cong có dạng:


$$E: y^2 = x^3 + (q - p)x^2 - Nx$$

Khóa AES được tạo ra từ hàm hash SHA-256 của chuỗi văn bản chứa tổng $p + q$. Do đó, mục tiêu tối thượng của chúng ta là tìm ra $S = p + q$.

### 2. Khai thác Isogeny bậc 2

Đoạn code thực hiện tạo một isogeny từ điểm $(0, 0)$: `iso = E.isogeny(E(0, 0))`.
Điểm $(0, 0)$ rõ ràng nằm trên đường cong $E$ và có bậc là 2 (vì $y = 0$). Theo công thức Vélu áp dụng cho isogeny bậc 2 với hạt nhân $\{(0, 0), \mathcal{O}\}$, đường cong đích (codomain curve) $E'$ sẽ có dạng:


$$E': y^2 = x^3 + A'x^2 + B'x$$


Với các hệ số mới được tính toán như sau:

* $A' = -2a_2 = -2(q - p)$
* $B' = a_2^2 - 4a_4 = (q - p)^2 - 4(-pq) = (q - p)^2 + 4pq = (p + q)^2 = S^2$

### 3. Thiết lập phương trình qua bất biến $j$ (j-invariant)

Bài toán cung cấp sẵn cho chúng ta tham số $j_{iso}$, tức là bất biến $j$ của đường cong đích $E'$. Công thức tính j-invariant của đường cong có dạng $y^2 = x^3 + Ax^2 + Bx$ là:


$$j = 256 \frac{(A^2 - 3B)^3}{B^2(A^2 - 4B)}$$

Áp dụng các tham số $A'$ và $B'$ của đường cong $E'$ vào:

* $A'^2 = 4(q - p)^2 = 4((p + q)^2 - 4pq) = 4(S^2 - 4N)$
* $A'^2 - 3B' = 4(S^2 - 4N) - 3S^2 = S^2 - 16N$
* $A'^2 - 4B' = 4(S^2 - 4N) - 4S^2 = -16N$

Thay vào công thức của $j$, ta được:


$$j_{iso} = 256 \frac{(S^2 - 16N)^3}{S^4(-16N)} = -\frac{16}{N} \frac{(S^2 - 16N)^3}{S^4} \pmod{P}$$

Đặt $X = S^2 = (p + q)^2$. Ta có thể viết lại phương trình trên thành một phương trình bậc 3 theo ẩn $X$:


$$j_{iso} \cdot N \cdot X^2 \equiv -16(X - 16N)^3 \pmod{P}$$

Khai triển và rút gọn, ta thu được phương trình chuẩn:


$$X^3 + \frac{(j_{iso} - 768)N}{16} X^2 + 768N^2 X - 4096N^3 \equiv 0 \pmod{P}$$

Vì $p, q$ có độ dài khoảng 400 bit, nên $X = (p + q)^2$ sẽ rơi vào khoảng 800 bit. Trong khi đó, $P$ là một số nguyên tố độ dài 812 bit. Do kích thước của $X < P$, nghiệm $X$ tính trên trường $\mathbb{F}_P$ cũng chính là nghiệm nguyên đúng trên tập số nguyên $\mathbb{Z}$. Từ đó ta lấy căn bậc hai của $X$ để tìm ra $S = p + q$.

---

### 4. SageMath Exploit Script

Dưới đây là đoạn mã SageMath giải quyết trực tiếp bài toán này. Bạn chỉ cần copy/paste script này vào môi trường chạy SageMath, nó sẽ giải phương trình và tự động thử giải mã AES để lấy cờ:

```python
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

```