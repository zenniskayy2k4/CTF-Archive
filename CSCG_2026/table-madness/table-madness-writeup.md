# CSCG 2026 — Table Madness (Misc)

**Flag:** `CSCG{8bf8967d0e0e82cf6b3b4f50e8404d4e}`

---

## Tổng quan

Bài này biến **iptables + ipset** thành một **boolean circuit (mạch logic số)**. Để bypass firewall và nhận flag, ta phải tìm đúng tổ hợp TCP source port thỏa mãn điều kiện logic phức tạp gồm ~58.000 rules.

---

## Kiến trúc hệ thống

Có 2 container Docker, mỗi container chạy một QEMU VM bên trong:

```
Attacker (internet)
        │ port 443 (TLS)
        ▼
[service-entry VM]  ──── QEMU socket ────▶  [service-target VM]
  vmentry.sh                                   flagger.py
  socat → bash shell                           flag server @ :1337
  IP: 192.168.100.1                            IP: 192.168.100.2
  NIC: 52:54:00:AA:BB:CC                       NIC: 52:54:00:DD:EE:FF
```

- **service-entry**: Expose bash shell qua `socat` trên port 1024 (wrapped TLS). VM này có card mạng thứ 2 nối vào VM target qua QEMU socket.
- **service-target**: Chạy `flagger.py` lắng nghe port 1337, gửi flag cho bất kỳ ai kết nối được. Nhưng bị bảo vệ bởi iptables cực kỳ phức tạp.

---

## Cơ chế bảo vệ: iptables/ipset as a Boolean Circuit

### Tổng quan

File `iptables.save` chứa ~58.000 rules và `ipset.save` chứa ~25.000 ipset. Toàn bộ hệ thống này mô phỏng một **mạch logic số** dùng IP address làm "bit":

- Nếu IP của attacker **nằm trong** một ipset → bit đó = 1
- Nếu IP của attacker **không nằm trong** một ipset → bit đó = 0

### Phase 1 — Nạp input bits (sport = 200xx)

```
-A INPUT -p tcp --dport 1337 --sport 20027 -j SET --add-set i00027 src
-A INPUT -p tcp --dport 1337 --sport 20028 -j SET --add-set i00028 src
```

Khi attacker kết nối đến port 1337 với **source port = 20027**, iptables thêm IP của attacker vào set `i00027` → bit 27 = 1. Có tổng cộng **730 input bits** tương ứng với 730 source port khác nhau.

Kết nối với sport = **1338** thì ngược lại — dùng `--del-set` để reset bit về 0.

### Phase 2 — Tính toán logic (sport = 1338)

Sau khi nạp input bits xong, kết nối với sport = 1338 sẽ kích hoạt toàn bộ **33.188 computation rules**. Các rules này thực hiện các phép toán boolean:

```
# NOT gate
-A INPUT --sport 1338 -m set ! --match-set i00028 src -j SET --add-set i00026 src

# OR gate (hai nhánh cùng ghi vào một set)
-A INPUT --sport 1338 -m set --match-set i00026 src -j SET --add-set i00023 src
-A INPUT --sport 1338 -m set --match-set i00025 src -j SET --add-set i00023 src

# AND gate
-A INPUT --sport 1338 -m set --match-set i00023 src -m set --match-set i00024 src -j SET --add-set i00021 src
```

### Phase 3 — ACCEPT nếu output = 1

```
-A INPUT -p tcp --dport 1337 --sport 1338 -m set --match-set i00000 src -m set --match-set i00001 src -j SET --add-set i00002 src
-A INPUT -p tcp --dport 1337 -m set --match-set i00002 src -j ACCEPT
-A INPUT -p tcp -j DROP
```

Chỉ khi IP của attacker nằm trong `i00002` (output của toàn bộ mạch logic = 1) thì packet mới được ACCEPT. Còn lại DROP hết.

---

## Giải pháp

### Bước 1: Lấy shell

```bash
ncat --ssl-verify <host> 443
# → bash shell trong VM entry với quyền root
```

Kiểm tra network đã được setup sẵn:
```bash
ping -c 1 192.168.100.2   # → OK
```

### Bước 2: Reverse engineer mạch logic bằng Z3

Thay vì brute force 2^730 tổ hợp, ta dùng **Z3 SAT solver** để giải mạch logic symbolically:

```python
from z3 import *
import re

# Parse input ports và computation rules từ iptables.save
# ...

# Tạo symbolic boolean variables cho mỗi input bit
inputs = {sname: Bool(sname) for sname in input_ports.keys()}

# Symbolic simulation: chạy từng computation rule,
# cập nhật state theo logic OR/AND/NOT
state = {sname: inputs.get(sname, BoolVal(False)) for sname in all_sets}

for conditions, action, target in comp_rules:
    cond_expr = And(*[
        (Not(state[sname]) if negated else state[sname])
        for sname, negated in conditions
    ])
    if action == 'add':
        state[target] = Or(state[target], cond_expr)
    else:
        state[target] = And(state[target], Not(cond_expr))

# Yêu cầu output = True rồi để Z3 tìm assignment
solver = Solver()
solver.add(state['i00002'] == True)
result = solver.check()  # → sat
```

Z3 tìm ra **82 source ports** cần thiết trong số 730 input bits.

### Bước 3: Exploit

Chạy script sau trong shell của VM entry:

```python
python3 << 'EXPLOIT'
import socket

TARGET_IP = "192.168.100.2"
TARGET_PORT = 1337

needed_ports = [
    20054, 20097, 20103, 20123, 20132, 20137, 20141, 20225, 20229, 20251,
    20255, 20303, 20321, 20326, 20348, 20363, 20369, 20392, 20436, 20465,
    20520, 20538, 20544, 20600, 20639, 20695, 20715, 20744, 20755, 20801,
    20855, 20917, 20969, 20981, 21013, 21100, 21109, 21121, 21167, 21171,
    21176, 21262, 21267, 21331, 21356, 21373, 21465, 21515, 21519, 21553,
    21644, 21688, 21806, 21863, 22069, 22253, 22290, 22365, 22385, 22422,
    22584, 22596, 22634, 22664, 22765, 22808, 22814, 22872, 22904, 22951,
    22998, 23060, 23081, 23175, 23222, 23374, 23453, 23553, 23700, 23911,
    24176, 25083
]

# Phase 1: Nạp từng input bit bằng cách kết nối với source port tương ứng
print(f"[*] Setting {len(needed_ports)} input bits...")
for i, sport in enumerate(needed_ports):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('', sport))
    s.settimeout(2)
    try: s.connect((TARGET_IP, TARGET_PORT))
    except: pass
    s.close()

# Phase 2: Trigger computation bằng sport=1338
# Nếu mạch logic = True → IP được thêm vào i00002 → ACCEPT
print("[*] Triggering computation with sport=1338...")
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('', 1338))
s.settimeout(5)
s.connect((TARGET_IP, TARGET_PORT))
print("[+] FLAG:", s.recv(4096).decode())
s.close()
EXPLOIT
```

### Output

```
[*] Setting 82 input bits...
  [20/82]
  [40/82]
  [60/82]
  [80/82]
[*] Triggering with sport=1338...
[+] FLAG: CSCG{8bf8967d0e0e82cf6b3b4f50e8404d4e}
```

---

## Key Insight

> **iptables + ipset có thể mô phỏng một máy tính Turing-complete.** Bài này encode một boolean circuit vào 58.000 firewall rules, trong đó TCP source port là "input" và việc IP có bị DROP hay ACCEPT là "output". Để bypass, ta phải giải bài toán SAT — tìm tổ hợp input bits (source ports) thỏa mãn circuit.

Công cụ then chốt: **Z3 SMT Solver** — symbolic execution qua toàn bộ 33.188 computation rules để tìm satisfying assignment.

---

## Tools

- `ncat` — kết nối TLS vào shell
- `z3-solver` (Python) — giải SAT problem
- `python3 socket` — gửi packets với source port tùy chỉnh
