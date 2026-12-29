# Writeup: Slippery Slope — DACH CTF 2026

**Category:** Forensics / Network Forensics / Cryptography  
**Flag:** `dach2026{plEa$e_NO_mOrE_crypTo_laYers}`  
**Tools:** Python 3, pycryptodome, dpkt, Wireshark (để phân tích thủ công)

---

## Tổng quan

Bài challenge cung cấp một file pcapng chứa lưu lượng WiFi cục bộ của Nintendo Switch. Hai máy Switch đang chơi Super Mario Maker 2 (SMM2) ở chế độ **Local Play** qua giao thức **LDN** (Local Direct Network) của Nintendo. Flag nằm trong phần mô tả của một level file được truyền qua mạng.

```
capture.pcapng
    └─ 802.11 WiFi (CCMP/WPA2 encrypted)
        └─ IPv4 / UDP
            └─ Pia Protocol (AES-GCM encrypted)
                └─ Stream Broadcast Reliable (proto 0x81)
                    └─ Level File Data (UTF-16LE)
                        └─ dach2026{plEa$e_NO_mOrE_crypTo_laYers}
```

Có **4 lớp** cần giải mã:
1. 802.11 CCMP (WPA2)  
2. Pia AES-GCM session encryption  
3. Stream Broadcast Reliable protocol reassembly  
4. Tìm flag trong UTF-16LE level data  

**Tài nguyên chính:** Tất cả các key đều có sẵn công khai trên wiki của [kinnay/NintendoClients](https://github.com/kinnay/NintendoClients/wiki).

---

## Bước 1: Phân tích capture với Wireshark

Mở file trong Wireshark, có thể thấy:
- Rất nhiều 802.11 management frames và data frames
- Trong management frames có **Action frames** kiểu vendor-specific (OUI `00:22:AA` = Nintendo)
- Data frames đều có bit **Protected** = 1 (encrypted với WPA2/CCMP)

Tìm kiếm frame Action đầu tiên → đây là **LDN Advertisement** của Nintendo Switch.

---

## Bước 2: Giải mã LDN Advertisement

### Cấu trúc Advertisement Frame

Nintendo Switch phát sóng advertisement định kỳ để các Switch khác có thể tìm thấy game. Frame này chứa thông tin session được mã hóa bằng AES-CTR với khóa dẫn xuất từ prod.keys.

```
Management frame body:
  [0]     0x7F          vendor-specific
  [1:4]   00 22 AA      Nintendo OUI
  [4]     4             LDN frame type
  [6:8]   01 01         Advertisement subtype
  [0x0C:] payload:
    [0:32]   network_id  (local_comm_id + scene_id + SSID)
    [32]     version
    [33]     format = 2  (AES-CTR)
    [34:36]  payload_size
    [36:40]  nonce (4 bytes)
    [40:]    AES-CTR encrypted data
```

### Dẫn xuất khóa Advertisement

Nintendo dùng một chuỗi dẫn xuất khóa từ các master key công khai:

```python
# prod.keys (có thể tìm thấy trên GitHub/SwitchBrew)
MASTER_KEY_00             = "c2caaff089b9aed55694876055271c7d"
AES_KEK_GENERATION_SOURCE = "4d870986c45d20722fba1053da92e8a9"
AES_KEY_GENERATION_SOURCE = "89615ee05c31b6805fe58f3da24f7aa8"

ADV_SOURCE = "191884743e24c77d87c69e4207d0c438"  # từ LDN-Protocol wiki

def derive_key(data, source):
    key = MASTER_KEY_00
    key = AES_ECB_DEC(AES_KEK_GENERATION_SOURCE, key)
    key = AES_ECB_DEC(source, key)
    key = AES_ECB_DEC(AES_KEY_GENERATION_SOURCE, key)
    key = AES_ECB_DEC(SHA256(data)[:16], key)
    return key

adv_key = derive_key(network_id, ADV_SOURCE)
```

Sau khi giải mã, ta đọc được `advertisement_info` chứa:
- `server_random` (16 bytes) → dùng để dẫn xuất CCMP key
- `application_data` → chứa `session_param` cho Pia

### Đọc Application Data

Từ trang wiki [LDN-Application-Data-(Pia)](https://github.com/kinnay/NintendoClients/wiki/LDN-Application-Data-(Pia)), format cho Pia 5.9-5.18:

```
[0x00]  session_id    (4B LE)   = 0x392DECAA
[0x04]  crc32_password (4B)     = 0x00000000
[0x08]  sys_comm_version (1B)   = 5  → Pia 5.18
[0x09]  header_size (1B)        = 24
[0x0A]  padding (2B)
[0x0C]  session_param (4B LE)   = 0xE7656279  ← KEY!
[0x10]  zeros (8B)
[0x18]  game-specific data...
```

**Kết quả:**
```
server_random  = d33f9c317a7f2b77a27b68e40f596f89
session_id     = 0x392DECAA
session_param  = 0xE7656279
```

---

## Bước 3: Giải mã 802.11 CCMP (WPA2)

### Dẫn xuất CCMP Key

LDN passphrase của SMM2 là `LunchPack2DefaultPhrase` (từ trang [LDN-Passphrases](https://github.com/kinnay/NintendoClients/wiki/LDN-Passphrases)):

```python
DATA_SOURCE     = "f1e7018419a84f711da714c2cf919c9c"
SMM2_PASSPHRASE = b"LunchPack2DefaultPhrase"

ccmp_key = derive_key(server_random + SMM2_PASSPHRASE, DATA_SOURCE)
# = c61075856042f408fdf28f3cfb1c3598
```

### Giải mã CCMP Frame

IEEE 802.11 CCMP sử dụng AES-CCM với:
- **Nonce** (13 bytes): `0x00 + addr2 (transmitter MAC) + PN (48-bit, big-endian)`
- **AAD**: `frame_control + addr1 + addr2 + addr3 + 0x0000`
- **MIC**: 8 bytes cuối của payload
- **Packet Number (PN)**: phân tán trong CCMP header 8 bytes

```python
# CCMP header (8 bytes sau MAC header):
pn = (raw[7]<<40 | raw[6]<<32 | raw[5]<<24 |
      raw[4]<<16 | raw[1]<<8  | raw[0])

nonce = b"\x00" + addr2 + struct.pack(">Q", pn)[2:]
aad   = struct.pack("<H", fc_word) + addr1 + addr2 + addr3 + b"\x00\x00"

cipher = AES.new(ccmp_key, AES.MODE_CCM, nonce=nonce, mac_len=8)
cipher.update(aad)
plaintext = cipher.decrypt_and_verify(enc[:-8], enc[-8:])
```

**Kết quả:** 3133/3375 frames giải mã thành công.

---

## Bước 4: Giải mã Pia AES-GCM

### Pia Protocol là gì?

**Pia** là middleware mạng của Nintendo để peer-to-peer communication. Các gói Pia được gửi qua UDP và có magic bytes `32 AB 98 64`.

### Dẫn xuất Pia Session Key

Từ trang [Pia-Game-Keys](https://github.com/kinnay/NintendoClients/wiki/Pia-Game-Keys):

| Game | Key |
|------|-----|
| Super Mario Maker 2 | `667c18475889faab61f93ef1da180971` |

Từ trang [Pia-Protocol](https://github.com/kinnay/NintendoClients/wiki/Pia-Protocol) (LDN 5.9-5.45):

> *"A random number generator is constructed using the session param as seed. Four random 32-bit integers are generated and appended to each other in little-endian byte order. The session key is generated by encrypting this buffer with AES, using a game-specific key."*

**SEAD RNG** là xorshift128 của Nintendo (từ [simontime/Resead](https://github.com/simontime/Resead)):

```python
def sead_init(seed):
    s[0] = (0x6C078965 * (seed ^ (seed >> 30)) + 1) & 0xFFFFFFFF
    # ... (MT-style seeding cho 4 states)

def sead_next(s):
    t = s[0] ^ ((s[0] << 11) & 0xFFFFFFFF)
    t = t ^ (t >> 8)
    s[3] = (s[3] ^ (s[3] >> 19)) ^ t
    return s[3]

# session_param từ app_data[0x0C] = 0xE7656279
rng      = sead_init(0xE7656279)
sead_buf = pack_4_u32_LE(sead_next × 4)
pia_key  = AES_ECB_ENC(SMM2_GAME_KEY, sead_buf)
# = fb2ed4f1837a722b149df99a4021177e
```

### Cấu trúc Pia Header (Version 4, Pia 5.18-5.21)

```
[0x00] 4B  magic = 32 AB 98 64
[0x04] 1B  flags: 0x84 = encrypted(1) + version(4)
[0x05] 1B  connection_id = 0 (broadcast)
[0x06] 2B  packet_id = 0
[0x08] 8B  AES-GCM nonce (từ header)
[0x10] 16B AES-GCM authentication tag
[0x20:]    encrypted messages
```

### GCM Nonce Construction

```python
# CRC32(session_id_LE + src_mac)[:3] + conn_id + header_nonce8
crc       = zlib.crc32(pack("<I", session_id) + src_mac) & 0xFFFFFFFF
gcm_nonce = pack(">I", crc)[:3] + bytes([conn_id]) + header_nonce8

# Verify: CRC32(0xAA EC 2D 39 + 98:B6:E9:03:82:47) = 0xF8F4E01C
# → nonce prefix = F8 F4 E0 ✓ matches packet
```

### Giải mã

```python
aes = AES.new(pia_key, AES.MODE_GCM, nonce=gcm_nonce)
messages_raw = aes.decrypt_and_verify(ciphertext, gcm_tag)
```

**Kết quả:** 3123 Pia packets giải mã thành công.

---

## Bước 5: Parse Pia 5.18 Variable Message Format

Sau khi giải mã Pia, plaintext chứa một danh sách các **messages** với format biến đổi. Mỗi message bắt đầu bằng một **presence byte** chỉ ra các field nào có mặt:

```
Presence byte (1B):
  bit0 (0x01): message flags (1B)
  bit1 (0x02): payload size  (2B BE)
  bit2 (0x04): protocol type (1B) + port (3B)
  bit3 (0x08): destination constant_id (8B)
  bit4 (0x10): source constant_id (8B)
  ↑ Các field KHÔNG có trong presence byte được kế thừa từ message trước
  bits 5,6: có trong byte nhưng KHÔNG consume bytes thêm trong Pia 5.18!

Payload được pad tới bội số của 4 bytes bằng 0xFF.
Message list kết thúc khi presence byte = 0x00.
```

Ví dụ parse packet 1456 bytes:
```
[0x00] presence = 0x7F (bits 0-6)
[0x01] msg_flags = 0x01
[0x02:04] payload_size = 0x0578 = 1400
[0x04:08] proto=0x81 port=0x000064
[0x08:16] destination = 0000000000000002
[0x16:24] source = e9824703b6980000
[0x18:]   payload (1400 bytes) → SBR data!
```

**Protocol 0x81** = Stream Broadcast Reliable — đây là giao thức truyền level!

---

## Bước 6: Reassemble Stream Broadcast Reliable

### Cấu trúc SBR Payload

Qua quan sát các packet lớn (1456 bytes):
```
[0]    stream_id      = 3   (level file, challenge hint: stream 1=level, 2=thumbnail)
[1]    flags          = 0x00 (bit0=first_fragment)
[2:4]  base_sequence  = 0x0567
[4:6]  fragment_index = 7, 9, 11, ... (tăng dần 2 per packet)
[6:8]  unknown
[8:]   fragment data (~1386 bytes per packet)
```

### Reassembly

```python
reassembler = {}  # fragment_index -> data

for each SBR payload:
    sid       = payload[0]  # = 3
    frag_idx  = unpack(">H", payload[4:6])[0]
    data      = payload[8:]
    reassembler[frag_idx] = data

# Sort by fragment_index and concatenate
level_data = b"".join(reassembler[k] for k in sorted(reassembler))
```

**Kết quả:** 338 fragments × ~1386 bytes ≈ **470,496 bytes** of level data.

---

## Bước 7: Tìm Flag

Level file của SMM2 dùng UTF-16LE encoding cho user-facing text (username, description, v.v.).

```python
text = level_data.decode("utf-16-le", errors="replace")
flag = re.search(r"dach\w*\{[^}]*\}", text).group()
```

🏁 **FLAG: `dach2026{plEa$e_NO_mOrE_crypTo_laYers}`**

---

## Summary: Key Derivation Chain

```
prod.keys (public)
    │
    ├─[ADV_SOURCE]──→ adv_key ──→ Decrypt LDN Advertisement
    │                                 ↓
    │                             server_random + session_param + session_id
    │
    ├─[DATA_SOURCE]─→ ccmp_key ──→ Decrypt 802.11 CCMP frames
    │   (server_random + "LunchPack2DefaultPhrase")
    │
Pia-Game-Keys wiki
    │
    └─ SMM2_GAME_KEY = 667c18475889faab61f93ef1da180971
            │
            └─ AES_ECB_ENC(SEAD(session_param)×4_LE, SMM2_GAME_KEY)
                    │
                    └─ pia_session_key ──→ Decrypt Pia AES-GCM
                                                ↓
                                         Pia 5.18 messages
                                                ↓
                                         Proto 0x81 SBR
                                                ↓
                                         Reassemble stream_id=3
                                                ↓
                                         Level data (UTF-16LE)
                                                ↓
                              dach2026{plEa$e_NO_mOrE_crypTo_laYers}
```

---

## Tài liệu tham khảo

| Tài liệu | URL |
|----------|-----|
| kinnay NintendoClients wiki | https://github.com/kinnay/NintendoClients/wiki |
| LDN Protocol | /wiki/LDN-Protocol |
| LDN-Application-Data-(Pia) | /wiki/LDN-Application-Data-(Pia) |
| LDN-Passphrases | /wiki/LDN-Passphrases |
| Pia-Protocol | /wiki/Pia-Protocol |
| Pia-Game-Keys | /wiki/Pia-Game-Keys |
| ENL-Key-Generation | /wiki/ENL-Key-Generation |
| SEAD-RNG | /wiki/SEAD-RNG |
| simontime/Resead | https://github.com/simontime/Resead |
| SwitchBrew prod.keys | https://switchbrew.org |

---

## Những Bẫy (Pitfalls) Gặp Phải

1. **SMM2 Pia game key** — Phải dùng key từ **Pia-Game-Keys** wiki (`667c18...`) chứ KHÔNG phải key tính từ ENL-Key-Generation (`44a503...`). Hai key này KHÁC NHAU dù wiki nói ENL dùng cho Pia.

2. **CCMP AAD** — Phải dùng `frame_control` nguyên gốc (KHÔNG mask), kèm đủ 3 địa chỉ `addr1 + addr2 + addr3 + 0x0000`.

3. **Pia presence bits 5,6** — Khi parse Pia 5.18 messages, bit 5 và 6 trong presence byte CÓ thể set nhưng KHÔNG consume thêm bytes. Parser sai sẽ offset sai và miss hết messages.

4. **SBR fragment ordering** — Dùng `fragment_index` tại bytes [4:6] (incrementing by 2) làm key để sort, KHÔNG phải `sequence` tại [2:4].

5. **UTF-16LE** — Level data Nintendo Switch dùng UTF-16LE cho text, KHÔNG phải UTF-8.
