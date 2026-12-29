import base64, hashlib, ipaddress, time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives import hashes # <-- Đã thêm dòng này

IP_CUA_BAN = "34.41.203.237" # IP con VM GCP của bạn

def encode_name(name):
    name = name.lower().rstrip('.')
    out = b''
    for label in name.split('.'): out += bytes([len(label)]) + label.encode()
    return out + b'\x00'

def key_tag(flags, protocol, algorithm, pub_bytes):
    rdata = flags.to_bytes(2, "big") + protocol.to_bytes(1, "big") + algorithm.to_bytes(1, "big") + pub_bytes
    acc = 0
    for i, b in enumerate(rdata):
        if i & 1: acc += b
        else: acc += b << 8
    acc += (acc >> 16) & 0xFFFF
    return acc & 0xFFFF

# Sinh bộ Key
zsk_priv = ec.generate_private_key(ec.SECP521R1())
ksk_priv = ec.generate_private_key(ec.SECP521R1())

def get_key_data(priv, flag):
    pub = priv.public_key().public_numbers()
    pub_bytes = pub.x.to_bytes(66, "big") + pub.y.to_bytes(66, "big")
    return pub_bytes, base64.b64encode(pub_bytes).decode(), key_tag(flag, 3, 17, pub_bytes)

zsk_bytes, zsk_b64, zsk_kt = get_key_data(zsk_priv, 256)
ksk_bytes, ksk_b64, ksk_kt = get_key_data(ksk_priv, 257)

dnskey_rdata = (257).to_bytes(2, "big") + (3).to_bytes(1, "big") + (17).to_bytes(1, "big") + ksk_bytes
digest = hashlib.sha256(encode_name("trust-issues.tjc.tf.") + dnskey_rdata).hexdigest()

rdata = ipaddress.IPv4Address(IP_CUA_BAN).packed
rr_blob = encode_name("trust-issues.tjc.tf.") + (1).to_bytes(2, "big") + (1).to_bytes(2, "big") + (3600).to_bytes(4, "big") + len(rdata).to_bytes(2, "big") + rdata

now = int(time.time())
expiration = now + 86400
inception = now - 60

rrsig_rdata = (1).to_bytes(2, "big") + (17).to_bytes(1, "big") + (3).to_bytes(1, "big") + (3600).to_bytes(4, "big") + expiration.to_bytes(4, "big") + inception.to_bytes(4, "big") + zsk_kt.to_bytes(2, "big") + encode_name("trust-issues.tjc.tf.")
signed_blob = rrsig_rdata + rr_blob

# Sửa hàm Hash ở dòng dưới đây:
der_sig = zsk_priv.sign(signed_blob, ec.ECDSA(hashes.SHA512()))
r, s = decode_dss_signature(der_sig)
sig_b64 = base64.b64encode(r.to_bytes(66, "big") + s.to_bytes(66, "big")).decode()

print(f"""{{
  "Status": 0,
  "Answer": [
    {{ "name": "trust-issues.tjc.tf.", "type": 1, "TTL": 3600, "data": "{IP_CUA_BAN}" }},
    {{ "name": "trust-issues.tjc.tf.", "type": 46, "TTL": 3600, "data": "a 17 3 3600 {expiration} {inception} {zsk_kt} trust-issues.tjc.tf. {sig_b64}" }},
    {{ "name": "trust-issues.tjc.tf.", "type": 48, "TTL": 3600, "data": "257 3 17 {ksk_b64}" }},
    {{ "name": "trust-issues.tjc.tf.", "type": 48, "TTL": 3600, "data": "256 3 17 {zsk_b64}" }},
    {{ "name": "trust-issues.tjc.tf.", "type": 43, "TTL": 3600, "data": "{ksk_kt} 17 2 {digest}" }}
  ]
}}""")