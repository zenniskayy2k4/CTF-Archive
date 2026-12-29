import random
import base64
import struct
import requests
import dns.message
import dns.query
import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

HOST = '46.225.117.62'
PORT = 30005
ZONE_NAME = "xstf.pt."
ALGORITHM = 13
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

def exploit():
    print("[*] 1. Lấy thông tin RRSIG từ DNS-over-TCP...")
    q = dns.message.make_query(ZONE_NAME, dns.rdatatype.SOA)
    r = dns.query.tcp(q, HOST, port=PORT)

    inception, expiration, key_tag = None, None, None

    for ans in r.answer:
        if ans.rdtype == dns.rdatatype.RRSIG:
            rrsig = ans[0]
            inception = rrsig.inception
            expiration = rrsig.expiration
            key_tag = rrsig.key_tag
            break

    if not inception:
        print("[-] Không lấy được RRSIG!")
        return

    print(f"[+] Lấy thành công! Inception: {inception} | Expiration: {expiration} | Key Tag: {key_tag}")

    print("[*] 2. Tái tạo Private Key của Server...")
    random.seed(inception)
    key_bytes = bytes([random.randint(0, 255) for _ in range(32)])
    private_int = int.from_bytes(key_bytes, "big") % (P256_ORDER - 1) + 1
    private_key = ec.derive_private_key(private_int, ec.SECP256R1(), default_backend())
    print("[+] Đã sinh lại thành công Private Key.")

    print("[*] 3. Xây dựng RRset giả mạo và Ký tên...")
    target_name = "flag.xstf.pt."
    target_type = "TXT"
    target_ttl = 3600
    target_rdata = "pwned_by_me"

    def dns_name_to_wire(name):
        wire = b""
        for label in name.rstrip(".").split("."):
            wire += bytes([len(label)]) + label.lower().encode()
        wire += b"\x00"
        return wire

    # Logic format theo chuẩn file code của tác giả
    def build_rrsig_header(rtype_int, ttl, inc, exp, kt, signer_name):
        labels = len(signer_name.rstrip(".").split("."))
        header = struct.pack("!HBBI", rtype_int, ALGORITHM, labels, ttl)
        header += struct.pack("!I", exp)
        header += struct.pack("!I", inc)
        header += struct.pack("!H", kt)
        header += dns_name_to_wire(signer_name)
        return header

    def rdata_to_wire(rtype, rdata):
        if rtype == "TXT":
            encoded = rdata.encode()
            res = b""
            for i in range(0, len(encoded), 255):
                chunk = encoded[i:i+255]
                res += bytes([len(chunk)]) + chunk
            return res
        return rdata.encode()

    type_int = 16 # TXT type = 16
    rrsig_header = build_rrsig_header(type_int, target_ttl, inception, expiration, key_tag, ZONE_NAME)
    
    # build_rrset_wire format
    rdata_wire = rdata_to_wire(target_type, target_rdata)
    rrset_wire = dns_name_to_wire(target_name)
    rrset_wire += struct.pack("!HHI", type_int, 1, target_ttl)
    rrset_wire += struct.pack("!H", len(rdata_wire))
    rrset_wire += rdata_wire

    data_to_sign = rrsig_header + rrset_wire

    # Ký bằng ECDSA SHA256 và format lại chuẩn r||s theo RFC 6605
    der_signature = private_key.sign(data_to_sign, ec.ECDSA(hashes.SHA256()))
    r_val, s_val = decode_dss_signature(der_signature)
    raw_sig = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
    sig_b64 = base64.b64encode(raw_sig).decode()
    
    print(f"[+] Chữ ký (Base64): {sig_b64}")

    print("[*] 4. Bắn Request HTTP lên '/verify' để chiếm Flag...")
    url = f"http://{HOST}:{PORT}/verify"
    data = {
        "name": target_name,
        "type": target_type,
        "ttl": str(target_ttl),
        "rdata": target_rdata,
        "sig": sig_b64
    }

    resp = requests.post(url, data=data)
    print("\n--- SERVER RESPONSE ---")
    print(resp.text)

if __name__ == "__main__":
    exploit()