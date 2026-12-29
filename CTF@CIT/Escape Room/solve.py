#!/usr/bin/env python3
import re
import subprocess
import sys
from pathlib import Path


FLAG_RE = re.compile(r"CIT\{[^}\n]+\}")
SPICE = [0x13, 0x37, 0xC0DE, 0xBEEF, 0x5A, 0xACE, 0x4242, 0x900D, 0x1234, 0x777]
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def rol32(value: int, bits: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF


def room_signature(
    lights: int,
    vent: int,
    camera: int,
    patch: int,
    battery: int,
    mirror: int,
    hush: int,
) -> int:
    sig = 0xA17C3E29
    sig ^= 0x13579BDF if lights else 0x2468ACE0
    sig = rol32(sig, 7)
    sig = (sig + ((vent + 1) * 0x1F123BB5)) & 0xFFFFFFFF
    sig ^= ((camera + 3) * 0x045D9F3B) & 0xFFFFFFFF
    sig = (sig + ((patch + 5) * 0x27D4EB2D)) & 0xFFFFFFFF
    sig ^= 0xA5A55A5A if battery else 0x5A5AA5A5
    sig = (sig + (0x31415926 if mirror else 0x27182818)) & 0xFFFFFFFF
    sig ^= 0xDEADBEEF if hush else 0xBAD0C0DE
    return sig & 0xFFFFFFFF


def build_override_token(
    lights: int,
    vent: int,
    camera: int,
    patch: int,
    battery: int,
    mirror: int,
    hush: int,
) -> str:
    seed = room_signature(lights, vent, camera, patch, battery, mirror, hush) ^ 0x6F70656E
    out = []
    for idx in range(10):
        seed = (seed * 0x19660D + SPICE[idx] + 0x3C6EF35F) & 0xFFFFFFFF
        out.append(ALPHABET[(seed >> 27) & 31])
        if idx in (2, 5):
            out.append("-")
    return "".join(out)


def run_binary_with_payload(payload: str) -> str:
    proc = subprocess.run(
        ["./escaperoom"],
        input=payload,
        text=True,
        capture_output=True,
        check=False,
    )
    return proc.stdout + proc.stderr


def main() -> int:
    if not Path("./escaperoom").exists():
        print("[-] Không thấy file ./escaperoom trong thư mục hiện tại.")
        return 1

    lights = 0
    vent = 1
    camera = 3
    patch = 2
    battery = 1
    mirror = 1
    hush = 1

    token = build_override_token(lights, vent, camera, patch, battery, mirror, hush)

    commands = [
        "2",  # lights -> OFF
        "3",  # vent -> east bypass
        "4", "4", "4",  # camera -> bus 3
        "5", "5",  # patch count -> 2
        "6",  # battery -> engaged
        "7",
        "mirror",
        "hush",
        "back",
        "8",
        token,
        "0",
    ]
    payload = "\n".join(commands) + "\n"

    output = run_binary_with_payload(payload)
    match = FLAG_RE.search(output)

    print(f"[+] Override token: {token}")
    if match:
        print(f"[+] FLAG: {match.group(0)}")
        return 0

    print("[-] Không thấy flag. In 80 dòng cuối để debug:")
    lines = output.strip().splitlines()
    for line in lines[-80:]:
        print(line)
    return 2


if __name__ == "__main__":
    sys.exit(main())
