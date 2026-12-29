z1 = 0x3f12c87a7847acffea7cbbda8e65cfbbcaa987124424861b754773f48f9099cf
r  = 0xf1f9868668a5add66dd96d6712eab1fe6a94da480e2863a1671864b927b29494
s1 = 0xf6b890ba847741d34aace32aec779d81c41006d6b710e203deedb8442ff613f2

z2 = 0x45e656fff1a82884c860a495cb39c1e8634992e4e10c21887d64250c39e3c9bd
s2 = 0x8d30c4a40494387ed709bdd069c059e6303f8e0087646b69ea5d4933598f5a8d

# Các đường cong 256-bit phổ biến
curves = {
    "secp256k1": 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
    "NIST P-256 (secp256r1)": 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
}

for name, n in curves.items():
    # Tính (s1 - s2)^-1 mod n
    s_diff = (s1 - s2) % n
    try:
        s_diff_inv = pow(s_diff, -1, n)
    except ValueError:
        continue # Modular inverse không tồn tại

    # Tính k = (z1 - z2) * (s1 - s2)^-1 mod n
    z_diff = (z1 - z2) % n
    k = (z_diff * s_diff_inv) % n

    # Tính r^-1 mod n
    r_inv = pow(r, -1, n)

    # Tính d = r^-1 * (s1*k - z1) mod n
    d = (r_inv * (s1 * k - z1)) % n

    print(f"[*] Thử đường cong: {name}")
    print(f"  [+] Nonce (k): {hex(k)}")
    print(f"  [+] Private Key (d): {hex(d)}\n")
    try:
        print(f"Flag:", bytes.fromhex(hex(d)[2:]).decode())
    except:
        pass