#!/usr/bin/env python3
import os, sys, json, time, socket, struct, hmac, hashlib, argparse
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

HOST = "8875cf0267a7c5510933aebf9de827b9.chals.sekai.team"
PORT = 1337
BUILD = "CHIBILE-R3-20260615"

# From chibile.exe .rdata: RSA1 blob = e=010001, modulus below.
RSA_N_HEX = (
    "d460ce918e9898c8dab3fb406bc6c7065ea18a6d9adc36a7ca9aa0f0fc93dc02"
    "bf0ba54237c51df0fb5aa5bb1c9d50e955536a906578f5c58f4561c484fbcf"
    "6323eb1acb057072a37f89d81acbd03ae4c7ed3195feedcb17006c4350c2ee"
    "d2890790467e42d0b98b263a901e741819e39e445fc25a19e0be60df69ff5"
    "c3426bfdaa2476aa7be84d5745b02e7d451a09fefcf8e73b79ba1255b7920"
    "2cf45a8acffd6eef59d500fdd108125d8b0164925d8c2658fb9f334502ec50"
    "f69f85345b3dfaadb6a27263550a657a38543171958ba2b8176add7331f7c"
    "6ba07d019ecc7b0c09d0c963e6f61b0323ef7c979d0a5cbb3fac555f9b6"
    "fac9da7b2bd4e3b84bbb"
)
RSA_E = 65537

# Baked UM keys in eac_nocrt.dll. The first one is used by the DLL's attest
# routine; the second one is used by the secret-delivery c_um transform.
BK_UM_ATTEST = bytes.fromhex("add4acdb46be9e1ccd7ef733fd0d88043ab129be1a64b94e80f1e2a018d34af5")
BK_UM_SECRET = bytes.fromhex("9a47d31eb8056cf283217eca4d901b665fe80ab377c429d13ca6528b14ff9d70")
BK_KM = bytes.fromhex("4e912cd763ba18ef057ac3398651fd20a8146dbf429ed037cb60851cf32974ae")
GATE_KEY = bytes.fromhex("81928d9335c6452d2588b681d6ef98075a79b38684840fac5198c40e4842c0de")

ALPHABET = set(b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

def pkcs7_pad(x, block=16):
    n = block - (len(x) % block)
    return x + bytes([n]) * n

def pkcs7_unpad(x, block=16):
    if not x or len(x) % block:
        raise ValueError("bad padded length")
    n = x[-1]
    if n < 1 or n > block or x[-n:] != bytes([n]) * n:
        raise ValueError("bad pkcs7 padding")
    return x[:-n]

def aes_cbc_enc(key, iv, pt):
    enc = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).encryptor()
    return enc.update(pkcs7_pad(pt)) + enc.finalize()

def aes_cbc_dec(key, iv, ct):
    dec = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
    return pkcs7_unpad(dec.update(ct) + dec.finalize())

def xor_stream(buf, key, nonce16):
    out = bytearray(buf)
    pos = 0
    ctr = 0
    while pos < len(out):
        ks = hmac.new(key, nonce16 + struct.pack("<Q", ctr), hashlib.sha256).digest()
        for b in ks:
            if pos >= len(out):
                break
            out[pos] ^= b
            pos += 1
        ctr += 1
    return bytes(out)

def rsa_oaep_sha256_encrypt(msg):
    pub = rsa.RSAPublicNumbers(RSA_E, int(RSA_N_HEX, 16)).public_key(default_backend())
    return pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def recv_exact(sock, n):
    b = bytearray()
    while len(b) < n:
        c = sock.recv(n - len(b))
        if not c:
            raise EOFError("short read")
        b += c
    return bytes(b)

def send_record(host, port, plaintext, nonce16):
    aes_key = os.urandom(32)
    mac_key = os.urandom(32)
    xor_key = os.urandom(32)
    iv = os.urandom(16)

    masked = xor_stream(plaintext, xor_key, nonce16)
    ct = aes_cbc_enc(aes_key, iv, masked)
    wrapped = rsa_oaep_sha256_encrypt(aes_key + mac_key + xor_key + nonce16)
    assert len(wrapped) == 256

    rec = b"CBL2" + nonce16 + wrapped + iv + ct
    rec += hmac.new(mac_key, rec, hashlib.sha256).digest()

    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(struct.pack("<I", len(rec)) + rec)
        resp_len = struct.unpack("<I", recv_exact(s, 4))[0]
        resp = recv_exact(s, resp_len)

    if len(resp) < 52 or resp[:4] != b"CBR2":
        raise ValueError(f"bad response header: {resp[:16].hex()} len={len(resp)}")
    tag = hmac.new(mac_key, resp[:-32], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, resp[-32:]):
        raise ValueError("bad response hmac")
    pt_masked = aes_cbc_dec(aes_key, resp[4:20], resp[20:-32])
    return xor_stream(pt_masked, xor_key, nonce16)

def make_room_key():
    return hmac.new(GATE_KEY, b"secret-room", hashlib.sha256).digest()

UM_LABELS = {
    "um-keystream": lambda nonce16: b"um-keystream" + nonce16,
    "PROOF": lambda nonce16: b"PROOF" + nonce16,
    "nonce-only": lambda nonce16: nonce16,
    "nonce-um-keystream": lambda nonce16: nonce16 + b"um-keystream",
    "nonce-PROOF": lambda nonce16: nonce16 + b"PROOF",
    "PROOF-um-keystream": lambda nonce16: b"PROOF" + b"um-keystream" + nonce16,
}

UM_KEY_VARIANTS = {
    "gate-room-bk": lambda room_key: hmac.new(b"CHIBILE-GATE-V1", room_key + BK_UM_ATTEST, hashlib.sha256).digest(),
    "gate-bk-room": lambda room_key: hmac.new(b"CHIBILE-GATE-V1", BK_UM_ATTEST + room_key, hashlib.sha256).digest(),
    "bk-room": lambda room_key: hmac.new(BK_UM_ATTEST, room_key, hashlib.sha256).digest(),
    "room-bk": lambda room_key: hmac.new(room_key, BK_UM_ATTEST, hashlib.sha256).digest(),
    "gatekey-room-bk": lambda room_key: hmac.new(GATE_KEY, room_key + BK_UM_ATTEST, hashlib.sha256).digest(),
}

def make_um_attest(room_key, nonce16, variant="gate-room-bk:um-keystream"):
    # Mirrors kernel KM-ATTEST shape, using the DLL baked key and its visible labels.
    if ":" not in variant:
        variant = "gate-room-bk:" + variant
    key_name, label_name = variant.split(":", 1)
    if key_name not in UM_KEY_VARIANTS or label_name not in UM_LABELS:
        raise ValueError(f"unknown UM variant: {variant}")
    k = UM_KEY_VARIANTS[key_name](room_key)
    return hmac.new(k, UM_LABELS[label_name](nonce16), hashlib.sha256).digest()

def make_um_attest_dll(room_key, nonce16):
    if os.name != "nt":
        raise RuntimeError("DLL UM attest is only available on Windows")
    import ctypes

    dll_path = Path(__file__).resolve().with_name("eac_nocrt.dll")
    dll = ctypes.WinDLL(str(dll_path))
    get_proc = ctypes.windll.kernel32.GetProcAddress
    get_proc.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    get_proc.restype = ctypes.c_void_p
    fn_addr = get_proc(dll._handle, ctypes.c_void_p(1))
    if not fn_addr:
        raise RuntimeError("GetProcAddress ordinal 1 failed")

    fn_t = ctypes.WINFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
    fn = fn_t(fn_addr)
    if fn(0, None, None, None) != 1:
        raise RuntimeError("DLL init command failed")

    room = ctypes.create_string_buffer(room_key, len(room_key))
    nonce = ctypes.create_string_buffer(nonce16, len(nonce16))
    out = ctypes.create_string_buffer(32)
    if fn(10, ctypes.byref(room), ctypes.byref(nonce), ctypes.byref(out)) != 1:
        raise RuntimeError("DLL UM attest command failed")
    return out.raw

def make_km_attest(um_attest, nonce16):
    k = hmac.new(b"CHIBILE-GATE-V1", um_attest + BK_KM, hashlib.sha256).digest()
    return hmac.new(k, b"KM-ATTEST" + nonce16, hashlib.sha256).digest()

def phase1(host, port, um_variant="um-keystream", use_dll_um=False):
    nonce = os.urandom(16)
    room = make_room_key()
    um = make_um_attest_dll(room, nonce) if use_dll_um else make_um_attest(room, nonce, um_variant)
    km = make_km_attest(um, nonce)
    req = {
        "phase": 1,
        "nonce": nonce.hex(),
        "um_attest": um.hex(),
        "km_attest": km.hex(),
        "pid": os.getpid(),
        "ts": int(time.time()),
        "client_build": BUILD,
    }
    raw = json.dumps(req, separators=(",", ":")).encode()
    pt = send_record(host, port, raw, nonce)
    if pt[:4] != b"CBM1":
        raise ValueError(f"phase1 rejected/decode mismatch: {pt[:120]!r}")
    inner = json.loads(pt[4:].decode())
    print("[+] phase1:", json.dumps(inner, indent=2))
    return inner

def bhex(x):
    if isinstance(x, bytes):
        return x
    if isinstance(x, str):
        return bytes.fromhex(x)
    raise TypeError(type(x))

def rol8(x, n): return ((x << n) | (x >> (8-n))) & 0xff
def ror8(x, n): return ((x >> n) | (x << (8-n))) & 0xff

def dec_user(BK, LH, C):
    DK = hmac.new(BK, LH, hashlib.sha256).digest()
    out = bytearray()
    for i, c in enumerate(C):
        ks = hmac.new(DK, b"UM-KS" + struct.pack("<I", i // 32), hashlib.sha256).digest()
        out.append(rol8(c ^ ks[i % 32], 3) ^ BK[i % 32])
    return bytes(out)

def dec_kernel(BK, LH, C):
    DK = hmac.new(BK, LH, hashlib.sha256).digest()
    out = bytearray()
    for i, c in enumerate(C):
        ks = hmac.new(DK, b"KM-KS" + struct.pack("<I", i // 32), hashlib.sha256).digest()
        out.append(ror8(c ^ DK[(i * 7) % 32], 3) ^ ks[i % 32])
    return bytes(out)

def secrets_from_phase1(obj):
    um = dec_user(BK_UM_SECRET, bhex(obj["lh_um"]), bhex(obj["c_um"]))
    km = dec_kernel(BK_KM, bhex(obj["lh_km"]), bhex(obj["c_km"]))
    print(f"[+] typed_um = {um!r}")
    print(f"[+] typed_km = {km!r}")
    if len(um) != 12 or len(km) != 12 or not set(um) <= ALPHABET or not set(km) <= ALPHABET:
        print("[!] warning: secret charset/length check failed; BK/attest formula may be wrong")
    return um.decode(), km.decode()

def phase2(host, port, sid, typed_um, typed_km, out_path=None):
    nonce = os.urandom(16)
    req = {
        "phase": 2,
        "nonce": nonce.hex(),
        "sid": sid,
        "typed_um": typed_um,
        "typed_km": typed_km,
        "ts": int(time.time()),
        "client_build": BUILD,
    }
    raw = json.dumps(req, separators=(",", ":")).encode()
    pt = send_record(host, port, raw, nonce)
    if pt[:4] != b"CBF2":
        raise ValueError(f"phase2 rejected/decode mismatch: {pt[:200]!r}")
    body = pt[4:]
    print("[+] phase2 bytes:", len(body))
    if out_path or body.startswith(b"\x89PNG\r\n\x1a\n"):
        if out_path is None:
            out_path = "phase2.png"
        Path(out_path).write_bytes(body)
        print("[+] wrote", out_path)
    else:
        print("[+] phase2 raw:", body)
    try:
        print("[+] phase2 json:", json.dumps(json.loads(body.decode()), indent=2))
    except Exception:
        pass
    return body

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--phase1-json", help="offline: decrypt a saved phase1 JSON object instead of connecting")
    ap.add_argument("--dry", action="store_true", help="print derived local values only")
    ap.add_argument("--um-variant", default="um-keystream", help="UM attest variant to use")
    ap.add_argument("--use-dll-um", action="store_true", help="call eac_nocrt.dll to generate the exact UM attest")
    ap.add_argument("--out", help="write phase2 body to this file")
    ap.add_argument("--try-um-variants", action="store_true", help="try known UM attest variants against phase1")
    args = ap.parse_args()

    print("[+] room_key", make_room_key().hex())
    if args.dry:
        n = b"\x00" * 16
        um = make_um_attest_dll(make_room_key(), n) if args.use_dll_um else make_um_attest(make_room_key(), n, args.um_variant)
        km = make_km_attest(um, n)
        print("[+] sample um_attest", um.hex())
        print("[+] sample km_attest", km.hex())
        return

    if args.phase1_json:
        obj = json.loads(args.phase1_json)
    elif args.try_um_variants:
        last = None
        preferred = (
            "gate-room-bk:um-keystream",
            "gate-room-bk:PROOF",
            "gate-room-bk:nonce-only",
            "gate-room-bk:nonce-um-keystream",
            "gate-room-bk:nonce-PROOF",
            "gate-room-bk:PROOF-um-keystream",
        )
        rest = tuple(
            f"{key_name}:{label_name}"
            for key_name in UM_KEY_VARIANTS
            for label_name in UM_LABELS
            if f"{key_name}:{label_name}" not in preferred
        )
        for name in preferred + rest:
            print(f"[*] trying UM variant: {name}")
            try:
                obj = phase1(args.host, args.port, name, args.use_dll_um)
                print(f"[+] UM variant accepted: {name}")
                break
            except Exception as exc:
                last = exc
                print(f"[-] {name}: {exc}")
        else:
            raise SystemExit(f"no UM variant accepted; last error: {last}")
    else:
        obj = phase1(args.host, args.port, args.um_variant, args.use_dll_um)
    typed_um, typed_km = secrets_from_phase1(obj)
    phase2(args.host, args.port, obj["sid"], typed_um, typed_km, args.out)

if __name__ == "__main__":
    main()
