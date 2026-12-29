import itertools
import os
import struct
import subprocess
import string

BIN = "./chall_fast"
SO = "./oracle_loop.so"

TARGETS = {
    "T2": (0x237D0, 33093),
    "T3": (0x2B920, 30908),
    "T4": (0x331E0, 31531),
    "T5": (0x3AD10, 28920),
    "T6": (0x41E10, 29141),
    "T7": (0x48FF0, 29332),
    "T8": (0x50290, 33585),
    "T9": (0x585D0, 30602),
}

def u32(b):
    return struct.unpack("<I", b)[0]

def p32(x):
    return struct.pack("<I", x & 0xffffffff)

class Oracle:
    def __init__(self, name):
        off, size = TARGETS[name]
        env = {
            **os.environ,
            "LD_PRELOAD": SO,
            "TARGET_OFF": hex(off),
            "TARGET_SIZE": str(size),
        }

        self.p = subprocess.Popen(
            [BIN],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )

    def check_batch(self, values):
        data = b"".join(p32(v) for v in values)
        self.p.stdin.write(data)
        self.p.stdin.flush()
        return self.p.stdout.read(len(values))

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        self.p.wait()

def find_first(name, items, make_value, batch_size=512):
    oracle = Oracle(name)

    batch_values = []
    batch_items = []

    for item in items:
        value = make_value(item)
        batch_values.append(value)
        batch_items.append(item)

        if len(batch_values) >= batch_size:
            out = oracle.check_batch(batch_values)
            for obj, ok in zip(batch_items, out):
                if ok == 1:
                    oracle.close()
                    return obj, make_value(obj)

            batch_values.clear()
            batch_items.clear()

    if batch_values:
        out = oracle.check_batch(batch_values)
        for obj, ok in zip(batch_items, out):
            if ok == 1:
                oracle.close()
                return obj, make_value(obj)

    oracle.close()
    return None, None

def blocks_from_charset(charset, fixed_prefix=b"", fixed_suffix=b""):
    mid_len = 4 - len(fixed_prefix) - len(fixed_suffix)

    for mid in itertools.product(charset, repeat=mid_len):
        yield fixed_prefix + bytes(mid) + fixed_suffix

charset = (
    string.ascii_lowercase
    + string.digits
    + "_{}"
).encode()

w = [0] * 8

w[0] = u32(b"TBCT")
T2 = (w[0] + 0x11223344) & 0xffffffff

# verify T2
o = Oracle("T2")
assert o.check_batch([T2]) == b"\x01"
o.close()

print("[+] T2 =", hex(T2))

# w1 = bytes 4..7 = b"F{??"
item, T3 = find_first(
    "T3",
    blocks_from_charset(charset, fixed_prefix=b"F{"),
    lambda block: T2 ^ u32(block),
)

if item is None:
    raise SystemExit("[-] cannot find w1")

w[1] = u32(item)
T = T3

print("[+] w1 =", item, "T3 =", hex(T))

ops = [
    ("T4", lambda wi, T: (wi - T) & 0xffffffff),
    ("T5", lambda wi, T: T ^ wi),
    ("T6", lambda wi, T: (T + wi) & 0xffffffff),
    ("T7", lambda wi, T: T ^ wi),
    ("T8", lambda wi, T: (wi - T) & 0xffffffff),
    ("T9", lambda wi, T: T ^ wi),
]

for idx, (target, op) in enumerate(ops, start=2):
    print(f"[*] searching w{idx} for {target}...")

    suffix = b"}" if idx == 7 else b""

    item, newT = find_first(
        target,
        blocks_from_charset(charset, fixed_suffix=suffix),
        lambda block, T=T, op=op: op(u32(block), T),
        batch_size=256,
    )

    if item is None:
        raise SystemExit(f"[-] cannot find w{idx}")

    w[idx] = u32(item)
    T = newT

    print(f"[+] w{idx} =", item, target, "=", hex(T))

flag = b"".join(p32(x) for x in w)
print("[+] flag:", flag.decode(errors="replace"))