Đây là một bài toán mật mã kết hợp giữa việc bruteforce thời gian, tính toán thiên văn (ephemeris) và tấn công mạng lưới (Lattice Attack) vào một bộ sinh số giả ngẫu nhiên LCG bị cắt xén (Truncated LCG). 

Đặc biệt, bài toán có chứa một **Red Herring** (thông tin đánh lạc hướng) kinh điển. Dưới đây là cách giải chi tiết từng bước:

### 1. Phân tích bài toán
- **Mục tiêu chính**: Tìm được khóa `aes_key` để giải mã biến `ciphertext`. Khóa này được băm bằng SHA-256 từ `final_state` của một thuật toán sinh số (Trạng thái ở bước 29).
- **Bộ sinh số ngẫu nhiên (LCG)**: Các giá trị `t_val` được cung cấp trong file `output.txt` chính là 192-bit cao nhất của trạng thái bộ sinh LCG tại các bước $k \in \{0, 4, 10, 18, 28\}$. Tham số $a, b$ của LCG được tạo ra từ tọa độ của sao chổi Halley.
- **Thời gian (Epoch time)**: Thuật toán cần giờ, phút, giây chính xác của ngày 26/01/2026. Tuy thời gian bị ẩn, nhưng ta lại có mã băm `epoch_hash` (16 ký tự đầu của SHA-256(HH:MM:SS)). Ta dễ dàng bruteforce trong $24 \times 60 \times 60 = 86400$ trường hợp để khôi phục lại thời gian, từ đó lấy được chính xác tham số $a, b$.
- **Lỗ hổng DSA (Đánh lạc hướng!)**: Cuối file output, bài toán cung cấp chữ ký TAP Authentication Signatures sử dụng thuật toán DSA bị lỗi sử dụng lại nonce (`k_tap` giống nhau ở mọi chữ ký). Tuy nhiên, lỗ hổng này **chỉ là "cú lừa"**! Các giá trị `t_val` đã được in rõ ràng ở phía trên, và khóa AES không liên quan gì đến DSA private key. Ta có thể bỏ qua hoàn toàn phần chữ ký này.

### 2. Xây dựng Lattice (Mạng lưới) để tìm Trạng thái bị ẩn
Gọi trạng thái thứ $k$ của LCG là $s_k$. Ta có:
$$s_k = A_k s_0 + B_k \pmod p$$
(Với $A_k = a^k \pmod p$ và $B_k = b \frac{a^k - 1}{a - 1} \pmod p$)

Vì $t_k$ là 192-bit cao của $s_k$, nên phần 320-bit thấp (gọi là $x_k$) sẽ bị ẩn. Ta có thể viết $s_k = t_k \cdot 2^{320} + x_k$.
Thay vào phương trình trên:
$$t_k \cdot 2^{320} + x_k \equiv A_k(t_0 \cdot 2^{320} + x_0) + B_k \pmod p$$
$$\Rightarrow x_k \equiv A_k x_0 + \underbrace{(A_k t_0 \cdot 2^{320} + B_k - t_k \cdot 2^{320})}_{C_k} \pmod p$$

Ta cần tìm $x_0 \in[0, 2^{320})$ sao cho các $x_k \in[0, 2^{320})$. Để thuật toán mạng lưới (LLL) giải quyết tốt hơn, ta chuẩn hóa dải giá trị về tâm $0$ bằng cách đặt $x'_k = x_k - 2^{319}$. Khi đó $x'_k \in[-2^{319}, 2^{319})$. Phương trình trở thành:
$$x'_k \equiv A_k x'_0 + \underbrace{C_k + (A_k - 1)2^{319}}_{C'_k} \pmod p$$

Từ đó, ta có thể xây dựng một ma trận kích thước $6 \times 6$ (sử dụng 4 phương trình tại bước $k \in \{4, 10, 18, 28\}$) như sau:
$$
M = \begin{bmatrix}
1 & A_4 & A_{10} & A_{18} & A_{28} & 0 \\
0 & p & 0 & 0 & 0 & 0 \\
0 & 0 & p & 0 & 0 & 0 \\
0 & 0 & 0 & p & 0 & 0 \\
0 & 0 & 0 & 0 & p & 0 \\
0 & C'_4 & C'_{10} & C'_{18} & C'_{28} & 2^{319}
\end{bmatrix}
$$
Thuật toán LLL sẽ tìm ra một vector rút gọn ngắn có chứa trực tiếp giá trị $x'_0$. Có $x'_0$, ta dễ dàng tính lại được $x_0 \Rightarrow s_0 \Rightarrow s_{29}$ (`final_state`) và giải mã flag.

### 3. Script giải (SageMath)
Lưu đoạn code dưới đây thành file `solve.sage`. Bạn cần cài đặt các thư viện `skyfield`, `pycryptodome` và chạy nó thông qua SageMath.

```python
import os
import urllib.request
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from Crypto.Util.number import long_to_bytes
from sage.all import *

from skyfield.api import load as skyfield_load 
from skyfield.data import mpc
from skyfield.constants import GM_SUN_Pitjeva_2005_km3_s2 as GM_SUN

# --- 1. Crack time bằng Hash ---
target = "8b156702c993b9b5"
found_time = None
for h in range(24):
    for m in range(60):
        for s in range(60):
            time_str = f"{h:02d}:{m:02d}:{s:02d}"
            if hashlib.sha256(time_str.encode()).hexdigest()[:16] == target:
                found_time = (h, m, s)
                break
    if found_time: break

print(f"[*] Found time: {found_time[0]:02d}:{found_time[1]:02d}:{found_time[2]:02d}")

# Tải trước cơ sở dữ liệu để chạy Skyfield
if not os.path.exists('CometEls.txt'):
    urllib.request.urlretrieve("https://minorplanetcenter.net/iau/Ephemerides/Comets/Soft00Cmt.txt", 'CometEls.txt')

# --- 2. Tính toán a và b ---
year, month, day = 2026, 1, 26
hour, minute, second = found_time

ts = skyfield_load.timescale()
t = ts.utc(year, month, day, hour, minute, second)

with skyfield_load.open('CometEls.txt') as f:
    comets = mpc.load_comets_dataframe(f)
row = comets.set_index('designation', drop=False).loc['1P/Halley']

eph = skyfield_load('de421.bsp')
sun = eph['sun']
halley = sun + mpc.comet_orbit(row, ts, GM_SUN)

x_coord, y_coord, z_coord = sun.at(t).observe(halley).position.au
coord_string = f"{x_coord:.10f}_{y_coord:.10f}_{z_coord:.10f}"

a = int.from_bytes(hashlib.sha512((coord_string + "_A").encode()).digest(), 'big')
b = int.from_bytes(hashlib.sha512((coord_string + "_B").encode()).digest(), 'big')
print("[*] Derived a and b")

# --- 3. Dựng Lattice để tìm Trạng thái ban đầu ---
p = 10035410270612815279389330410121900529620495869479898461384631211745452304638984576440553552006414411373806160282016417372459090604747980402493134112626213
t_0  = 1129223615711367884405014640005288172041367198689786688285
t_4  = 579514026315281536883405991880758556036404753274817543322
t_10 = 1279648546218423539959079224022586160480305721841176089544
t_18 = 1946366015289015629063708515503091199628321083313573104031
t_28 = 3902208990133988884490762855871313599751888895643028675415

tk_list =[t_4, t_10, t_18, t_28]
k_list =[4, 10, 18, 28]

def get_AB(k, a, b, p):
    a, b, p = int(a), int(b), int(p)
    Ak = pow(a, k, p)
    Bk = (b * (pow(a, k, p) - 1) * pow(a - 1, -1, p)) % p
    return Ak, Bk

equations =[]
for k, tk in zip(k_list, tk_list):
    Ak, Bk = get_AB(k, a, b, p)
    Ck = (Ak * t_0 * (1 << 320) + Bk - tk * (1 << 320)) % p
    C_prime = (Ck + (Ak - 1) * (1 << 319)) % p
    equations.append((Ak, C_prime))

# Tạo ma trận bằng SageMath
M = Matrix(ZZ, 6, 6)
M[0, 0] = 1
for i, (Ak, C_prime) in enumerate(equations):
    M[0, i+1] = Ak
    M[i+1, i+1] = p
    M[5, i+1] = C_prime

W = 1 << 319
M[5, 5] = W

print("[*] Running LLL algorithm...")
L = M.LLL()

x0 = None
for row in L:
    if abs(row[5]) == W:
        x0_prime = row[0] if row[5] == W else -row[0]
        x0_candidate = x0_prime + W
        if 0 <= x0_candidate < (1 << 320):
            x0 = x0_candidate
            break

if x0 is None:
    print("[-] Failed to find x0")
    exit()
print(f"[*] Found lower bits x0 = {x0}")

# --- 4. Chạy mô phỏng để lấy trạng thái cuối (final state) ---
s = (t_0 << 320) + int(x0)
for i in range(28):
    s = (a * s + b) % p
assert (s >> 320) == t_28

final_state = (a * s + b) % p

# --- 5. Giải mã AES để lấy Flag ---
aes_key = hashlib.sha256(long_to_bytes(int(final_state))).digest()
iv = bytes.fromhex("ba04a327ffd0c69205ff5dcb5f463d9c")
ciphertext = bytes.fromhex("1879e4d0f174c9a6d2be99b6f632cc0f3ea89989e69dbd080761cb616b37d8eba37635de6c6475d741f69450c8259590")

cipher = AES.new(aes_key, AES.MODE_CBC, iv)
flag = unpad(cipher.decrypt(ciphertext), AES.block_size)
print("\n[+] FLAG:", flag.decode())
```