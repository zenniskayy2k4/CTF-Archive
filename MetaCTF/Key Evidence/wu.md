## 🔍 Phân tích bài: USB Keyboard Capture

### Loại file
`keyboard.pcap` là **Linux USB Memory-mapped capture** — ghi lại traffic của một thiết bị USB trên bus.

### Cách giải

**Bước 1 — Extract HID data**

Dùng `tshark` lấy field `usb.capdata`. Mỗi packet là 8 byte theo chuẩn **USB HID Boot Protocol**:

```
[modifier][reserved][key1][key2][key3][key4][key5][key6]
```

**Bước 2 — Decode scan codes**

- Byte đầu (modifier): `0x02` = **Left Shift** đang giữ
- Byte thứ 3 (key1): keycode của phím được nhấn

Tra **HID Usage Table** (keyboard page 0x07) để convert keycode → ký tự:

| Raw (hex) | Modifier | Keycode | Ký tự |
|---|---|---|---|
| `0200160000000000` | Shift | `0x16` = S | **S** |
| `00000e0000000000` | none | `0x0e` = K | **k** |
| `02002d0000000000` | Shift | `0x2d` = - | **_** |
| `00002a0000000000` | none | `0x2a` = Backspace | **[BS]** |

**Bước 3 — Kết quả**

```
SkillBit{HID_r3p0rt5_l34k_3v3ru[BS]y_k3y}
```

Có một lần nhấn **Backspace** giữa chừng (gõ nhầm `u` rồi xóa → sửa thành `y`), nên flag thực sự là:

**🚩 Flag: `SkillBit{HID_r3p0rt5_l34k_3v3ry_k3y}`**

---

### Key takeaway

Bài này là dạng **USB HID Keystroke Injection / Forensics** — rất phổ biến trong CTF. Script decode chuẩn cho dạng này:
1. `tshark -e usb.capdata` để extract raw bytes
2. Parse byte[0] (modifier) và byte[2] (keycode) 
3. Map qua HID Usage Table