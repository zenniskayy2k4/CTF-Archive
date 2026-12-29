from Crypto.Util.number import *
from Crypto.Util.Padding import pad
from Crypto.Cipher import AES
from hashlib import sha224
from random import randrange
import os

p = 148982911401264734500617017580518449923542719532318121475997727602675813514863
g = 2
assert isPrime(p // 2)

x = randrange(p)
y = pow(g, x, p)


def verify(s, e, msg):
    r_v = (pow(g, s, p) * pow(y, e, p)) % p
    return bytes_to_long(sha224(long_to_bytes(r_v) + msg).digest()) == e


def sign(msg, k):
    r = pow(g, k, p)
    e = bytes_to_long(sha224(long_to_bytes(r) + msg).digest()) % p
    s = (k - x * e) % (p - 1)
    return (s, e)


def xor(ba1, ba2):
    return bytes([_a ^ _b for _a, _b in zip(ba1, ba2)])


otp = os.urandom(32)

messages = [
    b"CEO report for steelsecure.ai 2026",
    b"gibson stocks. +3000%",
    b"Junior dev stocks. -40%",
    b"This time, our encryption scheme works 100%!",
    b"Remember to fire junior dev 1 before next earning call",
    b"Maybe even junior dev 2....",
]

print("p =", p)
print("g =", g)
print("y =", y)

signatures = []
for message in messages:
    k = bytes_to_long(xor(pad(message, 32)[::-1], otp))
    s, e = sign(message, k % p)
    assert verify(s, e, message)
    signatures.append((s, e))
    print(f"msg = {message}")
    print(f"sig = ({s}, {e})")

flag = open("flag.txt", "rb").read()
key = sha224(long_to_bytes(x)).digest()[:16]
iv = os.urandom(16)
cipher = AES.new(key, AES.MODE_CBC, iv)
ct = cipher.encrypt(pad(flag, 16)).hex()

print("ct =", ct)
print("iv =", iv.hex())
