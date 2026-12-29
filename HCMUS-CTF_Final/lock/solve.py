from pwn import *
from Crypto.Util.number import bytes_to_long, isPrime, inverse
import hashlib
from sage.all import ZZ, factor

def hash_to_prime(g, y, T):
    h = hashlib.sha256(f"{g}_{y}_{T}".encode()).digest()
    p = bytes_to_long(h)
    while not isPrime(p):
        p += 1
    return p

HOST = "chall.blackpinker.com"
PORT = 20413

io = remote(HOST, PORT)

io.recvuntil(b"g = ")
g = int(io.recvline().strip())

y = 2
io.sendlineafter(b"y: ", str(y).encode())

io.recvuntil(b"N = ")
N = int(io.recvline().strip())

logT = 50
T = 2 ** logT

# Gửi logT trước để server không đứng ở prompt logT
io.sendlineafter(b"logT: ", str(logT).encode())

print("[*] factoring N...")
fac = factor(ZZ(N))
p, q = [int(x[0]) for x in fac]
print("[+] p =", p)
print("[+] q =", q)

phi = (p - 1) * (q - 1)

l = hash_to_prime(g, y, T)
r = pow(2, T, l)

a = y * inverse(pow(g, r, N), N) % N
d = inverse(l, phi)
pi = pow(a, d, N)

assert 1 < pi < N - 1
assert (pow(pi, l, N) * pow(g, r, N)) % N == y

io.sendlineafter(b"pi: ", str(pi).encode())
io.interactive()