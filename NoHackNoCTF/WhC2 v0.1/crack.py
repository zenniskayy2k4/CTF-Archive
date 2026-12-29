import sys
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

nonce = bytes.fromhex("738b72d2bb9db8a8f0b3e244")
ct = bytes.fromhex(
    "4e9653052dd6cce90e409ca67d3d820e1cab84df9564c9c9"
    "a9c1b4331dceb8e016753997c96ebe8e37d0c5844d0786fd6"
    "cd39dcbedd8afaf462b11ef1fd93ae384ba1b518cbc6242"
    "c3069ddac5c88189d35d1b5352442ab7b9649f4ba7b7975"
    "fc491daf3d0099bbe95aac8014af70c6f"
)

cnt = 0

for line in sys.stdin:
    pw = line.rstrip("\r\n")
    cnt += 1

    if cnt % 100000 == 0:
        print(f"[*] tried {cnt}: {pw!r}", file=sys.stderr)

    try:
        pt = AESGCM(hashlib.sha256(pw.encode()).digest()).decrypt(nonce, ct, None)
        print("[+] HIT password:", repr(pw))
        print("[+] config:", pt.decode(errors="replace"))
        break
    except Exception:
        pass
else:
    print(f"[-] no hit after {cnt} candidates", file=sys.stderr)