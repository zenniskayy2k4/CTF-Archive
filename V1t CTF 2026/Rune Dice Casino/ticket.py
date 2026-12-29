from hashlib import sha256
from secrets import token_bytes
from .config import TOKEN_SECRET_LEN

SERVER_MAC_KEY = token_bytes(TOKEN_SECRET_LEN)

def encrypt_ticket_sha256():
    msg = b"name=guest&table=rune-dice&admin=false"
    mac = sha256(SERVER_MAC_KEY + msg).hexdigest()
    return msg, mac

def verify_admin_ticket_sha256(forged_msg, forged_mac_hex):
    if len(forged_mac_hex) != 64:
        return "CLEARANCE = ERROR: INVALID FORMAT"
    try:
        int(forged_mac_hex, 16)
    except ValueError:
        return "CLEARANCE = ERROR: INVALID FORMAT"
    expected = sha256(SERVER_MAC_KEY + forged_msg).hexdigest()
    if expected != forged_mac_hex.lower():
        return "CLEARANCE = ERROR: ACCESS DENIED"
    fields = forged_msg.split(b"&")
    if b"admin=true" in fields:
        return "CLEARANCE = GRANTED"
    return "CLEARANCE = ERROR: ACCESS DENIED"