## Flag

```text
brunner{k33p_53nd1ng_th3_me55ag3s}
```

### Attack chain

Điểm đáng ngờ nhất trong PCAP là DNS traffic từ:

```text
192.168.1.100
        |
        v
targwuwrnhos.com
        |
        v
203.0.113.5
```

Có rất nhiều HTTP/FTP/SMTP traffic để gây nhiễu, nhưng DNS mới là nơi chứa dữ liệu thật.

Filter trong Wireshark:

```text
dns.qry.name contains "targwuwrnhos.com"
```

Sẽ thấy sequence kiểu:

```text
fc2s77jar2gqgafci4mbu4clou2gfciqcerci.targwuwrnhos.com
lmng3ntqmsxaq6prsqh6sxsoasodd6ng7.targwuwrnhos.com
duzfupucvdeillyi5ljlkb6afiqwyfrjnay5pnklod.targwuwrnhos.com
qoxtixy7ehdpwja3jtornpdzu2jj6ytgrasxv4.targwuwrnhos.com
5hxgw3orxpsqbhpoe5erkscaqeabosaecyavwisqqj4yjq.targwuwrnhos.com
```

Các prefix này trông rất giống Base32. Ghép chúng lại theo thứ tự packet rồi Base32 decode:

```python
import base64

s = (
    "fc2s77jar2gqgafci4mbu4clou2gfciqcerci"
    "lmng3ntqmsxaq6prsqh6sxsoasodd6ng7"
    "duzfupucvdeillyi5ljlkb6afiqwyfrjnay5pnklod"
    "qoxtixy7ehdpwja3jtornpdzu2jj6ytgrasxv4"
    "5hxgw3orxpsqbhpoe5erkscaqeabosaecyavwisqqj4yjq"
)

data = base64.b32decode(s.upper() + "=" * ((8-len(s)%8)%8))
open("stage1.zst", "wb").write(data)
```

Output bắt đầu bằng:

```text
28 b5 2f fd
```

Đây là magic của **Zstandard**.

Decompress:

```powershell
zstd -d stage1.zst -o stage1.txt
```

Ta được:

```text
Tonight we'll encrypt their disks so they lose their Brunsviger cake recipe. brunner{k33p_53nd
Send the encryption key, and We include the IV 
```

=> phần đầu flag:

```text
brunner{k33p_53nd
```

---

Tiếp theo có request:

```text
update.targwuwrnhos.com
```

DNS server `203.0.113.5` trả một TXT record:

```text
KLUv/SAQgQAAQnJ1bm4zckszeUFFU0NCQw==
```

Base64 decode:

```python
import base64

x = base64.b64decode(
    "KLUv/SAQgQAAQnJ1bm4zckszeUFFU0NCQw=="
)
open("key.zst", "wb").write(x)
```

Nó lại có Zstd magic. Decompress:

```text
Brunn3rK3yAESCBC
```

Đúng 16 bytes:

```text
Brunn3rK3yAESCBC
```

=> **AES-128 key**, và tên cũng hint rõ `AESCBC`.

---

Sau đó xuất hiện phase DNS tunneling thứ hai trên các source port `36000` → `36009`:

```text
fc2s77laaaaaccaaawssaz5yzsflg72nnx22cvaj6s55...
5mlpk3pxrnxylqcen2zxo6qb444dug4lpqbgvqmi2vusir5hkq...
jeqx2io53yrgk6y7wn6bht6s7aogmxh66a6xjytmn...
...
rspvrbpw7t3t4zo4wc3sh7svfun4mgxl6v4675jru4nl5cahnq...
```

Ghép toàn bộ prefix theo packet order, Base32 decode rồi Zstd decompress.

Kết quả là đúng **256 bytes random-looking data**.

Quan trọng: stage 1 có câu:

```text
We include the IV
```

256 bytes chia như sau:

```text
[ 16-byte IV ][ 240-byte AES-CBC ciphertext ]
```

IV:

```text
05 a5 20 67 b8 cc 8a b3 7f 4d 6d f5 a1 54 09 f4
```

Decrypt:

```python
from cryptography.hazmat.primitives.ciphers import (
    Cipher, algorithms, modes
)
from cryptography.hazmat.primitives import padding

blob = open("stage2.bin", "rb").read()

key = b"Brunn3rK3yAESCBC"

iv = blob[:16]
ct = blob[16:]

dec = Cipher(
    algorithms.AES(key),
    modes.CBC(iv)
).decryptor()

pt = dec.update(ct) + dec.finalize()

unpad = padding.PKCS7(128).unpadder()
pt = unpad.update(pt) + unpad.finalize()

print(pt.decode())
```

Plaintext:

```text
Ingredients
Dough
20 g yeast
100 ml milk, room temperature
40 g butter
1 egg
40 g sugar
½ tsp salt
A pinch of ground cardamom
250 g all-purpose flour
Filling
150 g brown sugar
150 g butter
1 tsp ground cinnamon

1ng_th3_me55ag3s}
```

=> phần cuối:

```text
1ng_th3_me55ag3s}
```

Ghép lại:

```text
brunner{k33p_53nd
+
1ng_th3_me55ag3s}
```

### Final

```text
brunner{k33p_53nd1ng_th3_me55ag3s}
```

Cuối capture còn có:

```text
brunnerlocked.targwuwrnhos.com
```

và C2 trả:

```text
Done, get out!
```

nên chain khá rõ: **DNS tunnel → attacker instruction → lấy AES key qua DNS TXT → exfil encrypted recipe qua DNS → AES-CBC decrypt → flag**. Các PNG/HTTP traffic đúng là distraction; mình không cần nhìn ảnh nào.
