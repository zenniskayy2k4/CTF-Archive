import base64
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

PUBLIC_PEM = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
)


def b64u(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def b64u_dec(seg: str) -> bytes:
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg)


def issue(payload: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT"}
    signing_input = (
        b64u(json.dumps(header, separators=(",", ":")).encode())
        + b"."
        + b64u(json.dumps(payload, separators=(",", ":")).encode())
    )
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return (signing_input + b"." + b64u(signature)).decode()


def verify(token: str) -> dict:
    header_b, payload_b, sig_b = token.split(".")
    header = json.loads(b64u_dec(header_b))
    signing_input = (header_b + "." + payload_b).encode()
    signature = b64u_dec(sig_b)
    alg = header.get("alg")

    if alg == "RS256":
        pub = serialization.load_pem_public_key(PUBLIC_PEM)
        pub.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "HS256":
        expected = hmac.new(PUBLIC_PEM, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, signature):
            raise ValueError("signature mismatch")
    else:
        raise ValueError("unsupported alg")

    return json.loads(b64u_dec(payload_b))
