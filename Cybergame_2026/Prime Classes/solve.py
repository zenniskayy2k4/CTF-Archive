import gmpy2
import math
from Crypto.Util.number import long_to_bytes
from primeclass import smallClass, middleClass, bigClass

c = 11734104621330122306051619458715549004966317444961687995511160662947540811139016172479786084339259250279133231484381252142572455923343441751909630006132634029551489956942278382797498244055166471670128996856518381928842972347156560863686418916083864033481250591063552682189700701642321082374834368254671
n = 77568798730065799432351396345551612226901205428287848997625975245113641493265848893286902516448430900148338393806704265615308335340205339876413650967390590557449703078900802918577489564020403891166774121888943505500213272896573003841536554648722172519028834575573537070337576785183121093654306011906187
e = 3

# Dùng set() để lặp nhanh hơn và bỏ qua các số lặp trong chính mảng
for p1 in set(smallClass):
    for p2 in set(middleClass):
        for p3 in set(bigClass):
            # 1. Dùng tập hợp để loại bỏ số nguyên tố bị trùng chéo giữa các class
            primes = set([p1, p2, p3])
            P = math.prod(primes)
            
            # 2. Tính P^3 mod n
            P3 = pow(P, 3, n)
            
            # 3. Tính nghịch đảo của P^3 trong modulo n
            try:
                inv_P3 = pow(P3, -1, n)
            except ValueError:
                continue
            
            # 4. Tìm phần dư x^3
            x3_base = (c * inv_P3) % n
            
            # 5. Duyệt thêm i phòng trường hợp m^3 vượt quá n một chút
            for i in range(10):
                val = x3_base + i * n
                x, is_perfect_cube = gmpy2.iroot(val, 3)
                
                if is_perfect_cube:
                    print(f"\n[+] TÌM THẤY! primes = {primes}, i = {i}")
                    m = int(x) * P
                    flag = long_to_bytes(m)
                    print(f"[+] Flag: {flag.decode('utf-8', errors='ignore')}")
                    exit(0)

print("\n[-] Không tìm thấy flag.")