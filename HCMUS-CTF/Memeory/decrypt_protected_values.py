import base64
import hashlib
import re
from pathlib import Path

from Cryptodome.Cipher import Salsa20


STREAM_KEY = bytes.fromhex(
    "89915b2ef9e55dc6fec6dd8dfd100061ffa73a34804b06ef3e8deffca681332e"
)


def clean_ascii(blob: bytes) -> str:
    return blob.decode("utf-8", errors="replace")


def main() -> None:
    data = Path("pid.2964.dmp").read_bytes()
    xmlish = clean_ascii(data)
    values = re.findall(r'<Value Protected="True">([A-Za-z0-9+/=]+)</Value>', xmlish)

    # One current value is corrupted in ASCII memory; the intact UTF-16 copy was recovered separately.
    values.append("4srUzbb793umvuoDuZ+HGBpaP6WuCm3nyRmlKy7DPH3j9A==")

    key = hashlib.sha256(STREAM_KEY).digest()
    cipher = Salsa20.new(key=key, nonce=bytes.fromhex("e830094b97205d2a"))

    # KeePass protected stream is consumed in XML order.
    seen = set()
    for idx, value in enumerate(values):
        if value in seen:
            continue
        seen.add(value)
        raw = base64.b64decode(value)
        plain = cipher.encrypt(raw)
        print(idx, value, "=>", plain.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
