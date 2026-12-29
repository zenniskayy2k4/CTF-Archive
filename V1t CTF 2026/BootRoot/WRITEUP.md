# BootRoot: Root of No Return

## Challenge

Ta được cung cấp một disk image:

```bash
qemu-system-i386 -m 512 -hda V1t_win2k_disk.qcow2
```

Mô tả nói máy Windows 2000 bị brick sau khi chạy `eEyeBootRoot2005.exe`, sau đó chỉ còn màn hình đỏ với thông báo khiêu khích. Đây là dấu hiệu rất mạnh của bootkit/MBR wiper: chương trình Windows ghi đè boot sector hoặc MBR, rồi làm máy crash/reboot.

Không cần boot image để giải. Cách an toàn hơn là phân tích tĩnh disk image và file EXE.

## 1. Inspect disk image

Image là QCOW2. Sau khi đọc header QCOW2 và map guest offset sang host offset, MBR ở guest offset `0x0` có signature hợp lệ:

```text
MBR signature: 55 aa
```

Partition table có một NTFS partition:

```text
type      : 0x07
start LBA : 63
```

NTFS VBR tại `63 * 512` có:

```text
OEM ID              : NTFS
bytes per sector    : 512
sectors per cluster : 4
cluster size        : 2048
$MFT LCN            : 8
MFT record size     : 1024
```

## 2. Extract the suspicious EXE from NTFS

Parse `$MFT` record 0 để lấy data runs của `$MFT`, sau đó iterate các FILE record và tìm tên file `eEyeBootRoot2005.exe`.

Kết quả:

```text
MFT record : 6418
path       : /Documents and Settings/test/Desktop/eEyeBootRoot2005.exe
size       : 115873
data run   : LCN 966215, length 57 clusters
sha256     : bbde7ee879e9f5afdeae260d0db5d2d27d59abfd00cfe56f7935354d51101461
```

Strings/imports của EXE cho thấy nó đúng là malware ghi disk:

```text
\\.\PhysicalDrive0
CreateFileA
WriteFile
RtlAdjustPrivilege
NtRaiseHardError
[*] EXPLOIT SUCCESSFULLY
```

Nó mở physical drive, ghi dữ liệu, rồi gọi hard error để crash/brick máy.

## 3. Reverse the PE

Binary còn giữ COFF/debug symbols. Symbol quan trọng:

```text
_main     at 0x401984
_mbrcode  in .data + 0x20
```

Luồng `main`:

```asm
call bExplode
call srand(time(0))
call ScreenMeltingEffect
call bsod
```

Trong đó `bExplode` là phần mở `\\.\PhysicalDrive0` và ghi `_mbrcode` xuống disk.

Trích 512 byte tại symbol `_mbrcode`, ta có MBR payload riêng của malware. Payload này khác MBR hiện có trong disk image, vì disk image đang giữ MBR Windows bình thường.

MBR payload bắt đầu bằng code BIOS text mode:

```asm
mov ah, 0x06
mov al, 0x00
mov bh, 0x4f
int 0x10
```

`0x4f` là nền đỏ, chữ trắng. Sau đó payload in message:

```text
Bo may de dia chi lai roi, co gioi thi tim toi va chan bo may de
```

## 4. Decode the flag

Cuối MBR payload có một chuỗi bị mã hóa:

```text
83 3e 81 88 3e 3f 85 3e 3d 6c 66 72 7b 6c 79 6e 7b 74 8a
```

Ngay trước đó có đoạn code:

```asm
mov bx, 0x7deb
mov cx, 0x13
sub byte ptr [bx], 0x0d
inc bx
loop ...
```

MBR được load tại `0x7c00`, nên địa chỉ `0x7deb` tương ứng offset:

```text
0x7deb - 0x7c00 = 0x1eb
```

Vậy lấy `0x13` byte tại offset `0x1eb`, rồi trừ mỗi byte `0x0d`.

```python
enc = mbr_code[0x1eb:0x1eb + 0x13]
flag = bytes((b - 0x0d) & 0xff for b in enc)
```

Kết quả:

```text
v1t{12x10_Yen_lang}
```

## Flag

```text
v1t{12x10_Yen_lang}
```

## Solve Script

Script kèm theo:

```bash
python solve.py
```

Output:

```text
[+] extracted: /Documents and Settings/test/Desktop/eEyeBootRoot2005.exe
[+] saved exe: ...\analysis_out\eEyeBootRoot2005.exe
[+] saved mbr: ...\analysis_out\exe_mbrcode.bin
[+] exe sha256: bbde7ee879e9f5afdeae260d0db5d2d27d59abfd00cfe56f7935354d51101461
[+] mbr sha256: eb6e4db5b2713b6887b2b6077882e6d4d8cca40da98a5757580576e586661ae2
[+] flag: v1t{12x10_Yen_lang}
```
