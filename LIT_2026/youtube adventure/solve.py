import base64

parts = [
    "bUB",  # quest1
    "TdD",  # quest2
    "NyM",  # quest3
    "TAx",  # quest4
    "fQ",   # quest5
    "==",   # quest6
]

encoded = "".join(parts)
suffix = base64.b64decode(encoded).decode()

flag = "LITCTF{y0uTuB3" + suffix

print(f"Encoded: {encoded}")
print(f"Decoded: {suffix}")
print(f"Flag:    {flag}")