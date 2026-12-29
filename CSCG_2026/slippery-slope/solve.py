#!/usr/bin/env python3
"""
CTF Writeup: Slippery Slope (DACH CTF 2026)
Category: Forensics / Network / Cryptography
Flag: dach2026{plEa$e_NO_mOrE_crypTo_laYers}

Challenge: Decrypt a Nintendo Switch LDN (Local Wireless) capture of
Super Mario Maker 2 local multiplayer to find the flag in a level description.

Layers of encryption:
  1. 802.11 CCMP (WPA2) -- LDN data key derived from prod.keys
  2. Pia AES-GCM session layer -- SMM2 game key + session_param from advertisement
  3. Stream Broadcast Reliable protocol reassembly (stream_id=3)
  4. Level data contains flag in UTF-16LE description field

Dependencies:
  pip install pycryptodome dpkt

Usage:
  python solve.py capture.pcapng
  python solve.py capture.pcap
"""

import sys
import struct
import zlib
import hashlib
import re
from Crypto.Cipher import AES
import dpkt


# ============================================================
# CONSTANTS & KEYS
# ============================================================

# Nintendo Switch prod.keys (publicly available from console homebrew)
MASTER_KEY_00             = bytes.fromhex("c2caaff089b9aed55694876055271c7d")
AES_KEK_GENERATION_SOURCE = bytes.fromhex("4d870986c45d20722fba1053da92e8a9")
AES_KEY_GENERATION_SOURCE = bytes.fromhex("89615ee05c31b6805fe58f3da24f7aa8")

# LDN key derivation sources (from kinnay NintendoClients wiki)
ADV_SOURCE  = bytes.fromhex("191884743e24c77d87c69e4207d0c438")
DATA_SOURCE = bytes.fromhex("f1e7018419a84f711da714c2cf919c9c")

# SMM2-specific constants (all publicly documented online)
SMM2_PASSPHRASE = b"LunchPack2DefaultPhrase"  # from kinnay LDN-Passphrases wiki
SMM2_GAME_KEY   = bytes.fromhex("667c18475889faab61f93ef1da180971")  # from kinnay Pia-Game-Keys wiki

# Pia protocol magic bytes
PIA_MAGIC = b"\x32\xab\x98\x64"


# ============================================================
# LAYER 1a: LDN KEY DERIVATION
# Reference: kinnay NintendoClients wiki / LDN-Protocol
# ============================================================

def aes_ecb_decrypt(data, key):
    return AES.new(key, AES.MODE_ECB).decrypt(data)


def ldn_derive_key(data, source):
    """
    Nintendo's LDN key derivation chain:
        key = master_key_00
        key = AES_ECB_DEC(aes_kek_generation_source, key)
        key = AES_ECB_DEC(source, key)
        key = AES_ECB_DEC(aes_key_generation_source, key)
        key = AES_ECB_DEC(SHA256(data)[:16], key)
    """
    key = MASTER_KEY_00
    key = aes_ecb_decrypt(AES_KEK_GENERATION_SOURCE, key)
    key = aes_ecb_decrypt(source, key)
    key = aes_ecb_decrypt(AES_KEY_GENERATION_SOURCE, key)
    return aes_ecb_decrypt(hashlib.sha256(data).digest()[:16], key)


def derive_advertise_key(network_id):
    """Key to decrypt LDN advertisement frames (AES-CTR)."""
    return ldn_derive_key(network_id, ADV_SOURCE)


def derive_data_key(server_random, password):
    """Key for 802.11 CCMP (WPA2) data frame encryption."""
    return ldn_derive_key(server_random + password, DATA_SOURCE)


# ============================================================
# LAYER 1b: SEAD RNG + PIA SESSION KEY
# Reference: simontime/Resead, kinnay SEAD-RNG wiki, kinnay Pia-Protocol wiki
# ============================================================

def sead_init(seed):
    """Initialize SEAD xorshift128 state from seed (Matsumoto-Nishimura seeding)."""
    seed &= 0xFFFFFFFF
    s = [0] * 4
    s[0] = (0x6C078965 * (seed ^ (seed >> 30)) + 1) & 0xFFFFFFFF
    s[1] = (0x6C078965 * (s[0] ^ (s[0] >> 30)) + 2) & 0xFFFFFFFF
    s[2] = (0x6C078965 * (s[1] ^ (s[1] >> 30)) + 3) & 0xFFFFFFFF
    s[3] = (0x6C078965 * (s[2] ^ (s[2] >> 30)) + 4) & 0xFFFFFFFF
    return s


def sead_next(s):
    """Generate next u32 from SEAD xorshift128 state."""
    t = s[0]
    t = (t ^ ((t << 11) & 0xFFFFFFFF)) & 0xFFFFFFFF
    t = (t ^ (t >> 8)) & 0xFFFFFFFF
    s[0] = s[1]; s[1] = s[2]; s[2] = s[3]
    s[3] = (s[3] ^ (s[3] >> 19)) & 0xFFFFFFFF
    s[3] = (s[3] ^ t) & 0xFFFFFFFF
    return s[3]


def make_pia_session_key(session_param, game_key):
    """
    Pia session key derivation for LDN 5.9-5.45:
      1. SEAD_RNG(session_param) -> generate 4 x u32 LE -> 16-byte buffer
      2. session_key = AES_ECB_ENC(game_specific_key, sead_buffer)
    """
    rng = sead_init(session_param)
    sead_buf = b"".join(struct.pack("<I", sead_next(rng)) for _ in range(4))
    return AES.new(game_key, AES.MODE_ECB).encrypt(sead_buf)


# ============================================================
# STEP 1: PARSE LDN ADVERTISEMENT FRAME
# Reference: kinnay LDN-Protocol wiki, LDN-Application-Data-(Pia) wiki
# ============================================================

def parse_advertisement(frame_body):
    """
    Parse LDN vendor-specific action frame.

    Frame structure after 802.11 MAC header:
      [0]      0x7F   vendor-specific
      [1:4]    00 22 AA   Nintendo OUI
      [4]      4      LDN subtype
      [5]      0
      [6:8]    01 01  advertisement frame type
      [8:12]   padding

      [0x0C:]  actual payload:
        [0:32]   network_id (local_comm_id + scene_id + SSID)
        [32]     version
        [33]     format (2=AES-CTR)
        [34:36]  payload_size
        [36:40]  AES-CTR nonce (4 bytes)
        [40:]    encrypted(SHA256 + advertisement_info)

    advertisement_info after decryption:
        [0:16]    server_random
        [16:18]   security_mode
        ... 8 participant slots (56 bytes each) ...
        [0x1D8:0x1DA]  padding
        [0x1DA:0x1DC]  application_data_size (BE)
        [0x1DC:]       application_data (up to 384 bytes)

    LDN-Application-Data-(Pia) format (Pia 5.9-5.18):
        [0x00]  session_id    (4B LE)
        [0x04]  crc32_password (4B)  -- 0 = no password
        [0x08]  sys_comm_version (1B) -- 5 = Pia 5.18
        [0x09]  header_size (1B)      -- 24
        [0x0A]  padding (2B)
        [0x0C]  session_param (4B LE) -- RANDOM, used for Pia key derivation
        [0x10]  zeros (8B)
        [0x18]  game-specific data
    """
    if len(frame_body) < 12:
        return None
    if frame_body[0] != 0x7F:
        return None
    if frame_body[1:4] != b"\x00\x22\xAA":
        return None
    if frame_body[4] != 4:
        return None
    if struct.unpack_from(">H", frame_body, 6)[0] != 0x0101:
        return None

    payload    = frame_body[0x0C:]
    network_id = payload[0:32]
    adv_size   = struct.unpack_from(">H", payload, 34)[0]
    nonce      = payload[36:40]

    # Derive advertisement key and decrypt
    adv_key   = derive_advertise_key(network_id)
    encrypted = payload[40:40 + 32 + adv_size]
    aes       = AES.new(adv_key, AES.MODE_CTR, nonce=nonce)
    decrypted = aes.decrypt(encrypted)

    # Verify SHA-256 integrity check
    sha_actual   = decrypted[:32]
    adv_raw      = decrypted[32:]
    header_data  = payload[0:40]
    expected_sha = hashlib.sha256(header_data + bytes(32) + adv_raw).digest()
    if sha_actual != expected_sha:
        return None

    server_random = adv_raw[0:16]

    # Extract and parse application_data
    app_size = struct.unpack_from(">H", adv_raw, 0x1DA)[0]
    app_data = adv_raw[0x1DC:0x1DC + app_size]

    if len(app_data) < 16:
        return None

    session_id    = struct.unpack_from("<I", app_data, 0x00)[0]
    session_param = struct.unpack_from("<I", app_data, 0x0C)[0]

    return {
        "server_random": server_random,
        "session_id":    session_id,
        "session_param": session_param,
    }


# ============================================================
# STEP 2: DECRYPT 802.11 CCMP (WPA2) DATA FRAMES
# Reference: IEEE 802.11-2020 Section 12.5.3
# ============================================================

def decrypt_ccmp_frame(frame, ccmp_key):
    """
    Decrypt a CCMP-protected 802.11 data frame.

    CCM nonce (13 bytes):
        [0]   = 0x00 (priority)
        [1:7] = transmitter MAC (addr2)
        [7:13]= 48-bit PN, big-endian

    AAD (authenticated data for MIC):
        frame_control(2B) + addr1 + addr2 + addr3 + 0x0000

    CCMP header layout (8 bytes after MAC header):
        [0:2] = PN bytes 0-1
        [2]   = 0x00 reserved
        [3]   = 0x20 (key ID field + ExtIV flag)
        [4:8] = PN bytes 2-5

    MIC = last 8 bytes of encrypted payload.
    """
    fc_word = struct.unpack_from("<H", frame, 0)[0]
    ftype   = (fc_word >> 2) & 3
    fsub    = (fc_word >> 4) & 0xF

    if ftype != 2 or not (fc_word >> 8 & 0x40):
        return None

    addr1    = frame[4:10]
    addr2    = frame[10:16]
    addr3    = frame[16:22]
    qos_off  = 2 if fsub == 8 else 0
    raw      = frame[24 + qos_off:]

    if len(raw) < 16:
        return None

    pn = (raw[7] << 40 | raw[6] << 32 | raw[5] << 24 |
          raw[4] << 16 | raw[1] << 8  | raw[0])
    enc   = raw[8:]
    nonce = b"\x00" + addr2 + struct.pack(">Q", pn)[2:]
    aad   = struct.pack("<H", fc_word) + addr1 + addr2 + addr3 + b"\x00\x00"

    try:
        c = AES.new(ccmp_key, AES.MODE_CCM, nonce=nonce, mac_len=8)
        c.update(aad)
        return c.decrypt_and_verify(enc[:-8], enc[-8:])
    except Exception:
        return None


# ============================================================
# STEP 3: DECRYPT PIA AES-GCM PACKETS
# Reference: kinnay Pia-Protocol wiki (Encryption section)
# ============================================================

def decrypt_pia_packet(pia_payload, pia_key, session_id, src_mac):
    """
    Decrypt Pia 5.18-5.21 AES-GCM packet.

    Pia header (32 bytes, header version 4):
        [0:4]  = magic (32 AB 98 64)
        [4]    = flags: 0x80=encrypted, 0x7F=version(4)
        [5]    = connection_id (0=broadcast)
        [6:8]  = packet_id (0 when connection_id=0)
        [8:16] = AES-GCM nonce (8 bytes from header)
        [16:32]= AES-GCM authentication tag (16 bytes)
        [32:]  = encrypted messages

    Full 12-byte GCM nonce for LDN (up to Pia 5.26):
        [0:3]  = CRC32(session_id_LE + src_mac)[:3]
        [3]    = connection_id
        [4:12] = 8-byte nonce from header
    """
    if len(pia_payload) < 32:
        return None
    if pia_payload[:4] != PIA_MAGIC:
        return None
    if not (pia_payload[4] & 0x80):
        return None

    conn_id       = pia_payload[5]
    header_nonce8 = pia_payload[8:16]
    gcm_tag       = pia_payload[16:32]
    ciphertext    = pia_payload[32:]

    crc       = zlib.crc32(struct.pack("<I", session_id) + src_mac) & 0xFFFFFFFF
    gcm_nonce = struct.pack(">I", crc)[:3] + bytes([conn_id]) + header_nonce8

    try:
        aes = AES.new(pia_key, AES.MODE_GCM, nonce=gcm_nonce)
        return aes.decrypt_and_verify(ciphertext, gcm_tag)
    except Exception:
        return None


# ============================================================
# STEP 4: PARSE PIA 5.18 VARIABLE MESSAGES
# Reference: kinnay Pia-Protocol wiki (Messages section, 5.18-5.26)
# ============================================================

def parse_pia_messages(data):
    """
    Parse Pia 5.18 variable-length message list.

    Presence byte meaning (which fields follow):
        bit0 (0x01): message flags (1B)
        bit1 (0x02): payload size  (2B BE)
        bit2 (0x04): protocol_type (1B) + port (3B)
        bit3 (0x08): destination constant_id (8B)
        bit4 (0x10): source constant_id (8B)
        bits 5-6:    defined in presence byte but consume NO bytes in Pia 5.18

    Fields not present are inherited from the previous message.
    Payload is padded to 4-byte alignment with 0xFF bytes.
    End of message list: presence byte == 0x00.

    Returns: list of (protocol_type, port, payload_bytes)
    """
    msgs       = []
    pos        = 0
    prev_proto = 0
    prev_port  = 0
    prev_ps    = 0

    while pos < len(data):
        presence = data[pos]; pos += 1
        if presence == 0:
            break

        ps    = prev_ps
        proto = prev_proto
        port  = prev_port

        if presence & 1:
            if pos >= len(data): break
            pos += 1  # msg_flags
        if presence & 2:
            if pos + 2 > len(data): break
            ps = struct.unpack_from(">H", data, pos)[0]; pos += 2
        if presence & 4:
            if pos + 4 > len(data): break
            proto = data[pos]
            port  = struct.unpack_from(">I", data, pos)[0] & 0xFFFFFF
            pos += 4
        if presence & 8:
            if pos + 8 > len(data): break
            pos += 8
        if presence & 16:
            if pos + 8 > len(data): break
            pos += 8
        # bits 5,6: DO NOT consume bytes in Pia 5.18

        if pos + ps > len(data): break
        payload = data[pos:pos + ps]; pos += ps
        pos += (4 - (pos % 4)) % 4  # 4-byte alignment

        prev_proto = proto; prev_port = port; prev_ps = ps
        msgs.append((proto, port, payload))

    return msgs


# ============================================================
# STEP 5: REASSEMBLE STREAM BROADCAST RELIABLE (proto 0x81)
# Reference: kinnay Stream-Broadcast-Reliable-Protocol wiki
# ============================================================

class StreamReassembler:
    """
    Reassembles fragmented data from Pia protocol 0x81.

    SBR payload structure (observed in SMM2):
        [0]    stream_id      (1B)
        [1]    flags          (1B): bit0 = first fragment (has total_size)
        [2:4]  base_sequence  (2B BE)
        [4:6]  fragment_index (2B BE): incrementing by 2 per fragment
        [6:8]  unknown        (2B)
        [8:]   fragment data

    The fragment_index is used for ordering (keys: 7, 9, 11, 13, ...).
    stream_id=3 = level file (confirmed by challenge description).
    """

    def __init__(self):
        self.fragments  = {}   # fragment_index -> data bytes
        self.total_size = None

    def add(self, payload):
        if len(payload) < 8:
            return
        flags    = payload[1]
        frag_idx = struct.unpack_from(">H", payload, 4)[0]
        data     = payload[8:]

        if flags & 1 and len(data) >= 4:
            self.total_size = struct.unpack_from(">I", data, 0)[0]
            data = data[4:]

        self.fragments[frag_idx] = data

    def assemble(self):
        return b"".join(self.fragments[k] for k in sorted(self.fragments))


# ============================================================
# MAIN SOLVE FUNCTION
# ============================================================

def solve(pcap_file):
    """
    Full decryption pipeline:
        1. Find LDN advertisement -> extract server_random, session_param
        2. Derive CCMP key (AES-CCM) for 802.11 frame decryption
        3. Derive Pia session key (AES-GCM) for Pia packet decryption
        4. For each decrypted frame: extract UDP -> Pia -> parse messages
        5. Collect proto 0x81 (SBR) payloads, sort by fragment_index
        6. Reassemble stream_id=3 (level file)
        7. Search for flag in UTF-16LE encoded level data
    """

    print("[*] Loading pcap:", pcap_file)
    with open(pcap_file, "rb") as f:
        cap    = dpkt.pcap.Reader(f)
        frames = list(cap)
    print(f"[*] {len(frames)} frames loaded")

    # --- Step 1: Find advertisement and extract session information ---
    print("[*] Searching for LDN advertisement frame...")
    adv_info = None

    for ts, buf in frames:
        if len(buf) < 4:
            continue
        rt_len = struct.unpack_from("<H", buf, 2)[0]
        frame  = buf[rt_len:]

        if len(frame) < 4:
            continue

        fc = struct.unpack_from("<H", frame, 0)[0]
        if (fc >> 2) & 3 != 0:   continue   # only management frames
        if (fc >> 4) & 0xF != 13: continue   # only action subtype

        info = parse_advertisement(frame[24:])
        if info is not None:
            adv_info = info
            break

    if not adv_info:
        print("[-] ERROR: No LDN advertisement found!")
        return None

    print(f"[+] Advertisement found!")
    print(f"    server_random  = {adv_info['server_random'].hex()}")
    print(f"    session_id     = 0x{adv_info['session_id']:08X}")
    print(f"    session_param  = 0x{adv_info['session_param']:08X}")

    # --- Step 2: Derive keys ---
    ccmp_key = derive_data_key(adv_info["server_random"], SMM2_PASSPHRASE)
    pia_key  = make_pia_session_key(adv_info["session_param"], SMM2_GAME_KEY)
    print(f"[+] CCMP key       = {ccmp_key.hex()}")
    print(f"[+] Pia session key= {pia_key.hex()}")

    # --- Steps 3-5: Decrypt frames, parse Pia, collect SBR ---
    print("[*] Decrypting and parsing all frames...")

    session_id     = adv_info["session_id"]
    reassemblers   = {}
    n_ccmp = n_pia = n_sbr = 0

    for ts, buf in frames:
        if len(buf) < 4:
            continue
        rt_len = struct.unpack_from("<H", buf, 2)[0]
        frame  = buf[rt_len:]

        # Decrypt 802.11 CCMP frame
        pt = decrypt_ccmp_frame(frame, ccmp_key)
        if pt is None:
            continue
        n_ccmp += 1

        # Check LLC/SNAP -> IPv4
        if len(pt) < 9 or pt[:3] != b"\xaa\xaa\x03":
            continue
        if struct.unpack_from(">H", pt, 6)[0] != 0x0800:
            continue

        # Parse IPv4 -> UDP
        ip  = pt[8:]
        ihl = (ip[0] & 0xF) * 4
        if len(ip) < 20 or ip[9] != 17:
            continue

        udp_pl = ip[ihl + 8:]

        # Check Pia magic and encrypted flag
        if len(udp_pl) < 32 or udp_pl[:4] != PIA_MAGIC:
            continue
        if not (udp_pl[4] & 0x80):
            continue

        # Decrypt Pia AES-GCM
        src_mac = frame[10:16]
        plain   = decrypt_pia_packet(udp_pl, pia_key, session_id, src_mac)
        if plain is None:
            continue
        n_pia += 1

        # Parse Pia variable messages
        for proto, port, payload in parse_pia_messages(plain):
            if proto != 0x81:
                continue
            if len(payload) < 8:
                continue
            n_sbr += 1
            sid = payload[0]
            if sid not in reassemblers:
                reassemblers[sid] = StreamReassembler()
            reassemblers[sid].add(payload)

    print(f"[+] CCMP frames decrypted : {n_ccmp}")
    print(f"[+] Pia packets decrypted : {n_pia}")
    print(f"[+] SBR messages collected: {n_sbr}")

    # --- Steps 6-7: Reassemble streams and search for flag ---
    print("[*] Reassembling streams...")
    flag_re = re.compile(r"dach\w*\{[^}]*\}")

    for sid, reasm in sorted(reassemblers.items()):
        data = reasm.assemble()
        n_frags = len(reasm.fragments)
        print(f"    Stream {sid}: {n_frags} fragments, {len(data)} bytes")

        # Search as raw text
        hit = flag_re.search(data.decode("latin-1", errors="replace"))
        if hit:
            return hit.group()

        # Search as UTF-16LE (Nintendo Switch default text encoding)
        try:
            text = data.decode("utf-16-le", errors="replace")
            hit  = flag_re.search(text)
            if hit:
                return hit.group()
        except Exception:
            pass

    return None


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <capture.pcap>")
        print()
        print("Convert pcapng to pcap first if needed:")
        print("  tshark -r capture.pcapng -w capture.pcap")
        sys.exit(1)

    result = solve(sys.argv[1])
    print()
    if result:
        print("=" * 50)
        print(f"FLAG: {result}")
        print("=" * 50)
    else:
        print("[-] Flag not found!")
