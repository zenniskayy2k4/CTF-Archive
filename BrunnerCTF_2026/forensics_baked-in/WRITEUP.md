# BrunnerCTF 2026 — Baked In

Flag:

```text
brunner{h1dd3n_1ngr3d13nts_1n_th3_r3c1p3}
```

## Tóm tắt

Challenge gồm một Linux disk image (`disk.E01`) và memory dump (`mem.dump`).
Flag không nằm dưới dạng plaintext trong filesystem. Có hai mảnh quan trọng:

1. ODS `results-from-judges.ods.bak` chứa hai chuỗi Base64 trong metadata.
2. Memory page-cache chứa payload `/tmp/.gnome-scache`; payload này là .NET ELF
   single-file bundle và chứa AES key/IV trong DLL embedded.

Nối hai token, Base64-decode rồi giải mã AES-128-CBC sẽ thu được flag.

## 1. Xác định phân vùng và ODS

Linux filesystem bắt đầu ở sector `2048`:

```bash
fls -r -p -o 2048 disk.E01 | rg 'results-from-judges|gnome-cache'
```

Kết quả quan trọng:

```text
r/r 940208:  home/baker/.config/libreoffice/4/user/backup/results-from-judges.ods.bak
r/r 942699:  home/baker/.config/autostart/gnome-cache-helper.desktop
```

Trích xuất ODS:

```bash
icat -o 2048 disk.E01 940208 > results-from-judges.ods
unzip -q results-from-judges.ods -d ods
```

Trong `ods/meta.xml`, phần cuối của `dc:title` và `dc:subject` là:

```text
iAOC5E/kZo090/MaLKq0F4TXhdQ77V1Q
BOxGVg/2t5eAuFlSKXjpFmjgIlOwLM0y
```

Nối lại:

```text
iAOC5E/kZo090/MaLKq0F4TXhdQ77V1QBOxGVg/2t5eAuFlSKXjpFmjgIlOwLM0y
```

Decode Base64:

```bash
printf '%s' \
'iAOC5E/kZo090/MaLKq0F4TXhdQ77V1QBOxGVg/2t5eAuFlSKXjpFmjgIlOwLM0y' \
| base64 -d > ciphertext.bin
```

Kết quả là 48 bytes ciphertext. Cell ẩn tại vị trí `(50,146)` của sheet chứa:

```text
stluser/ftc.yr3kab-3ht//:ptth
```

Đảo chuỗi cho ra `http://th3-bak3ry.ctf/results`. Macro Basic dùng URL này để
tải payload và chạy nó với ciphertext làm argument.

## 2. Khôi phục payload từ memory

`mem.dump` là ELF64 core dump với các physical `PT_LOAD` segments. Volatility3
cần một raw physical-memory layer, nên trước hết tạo sparse raw file bằng cách
đặt mỗi segment tại `p_paddr` tương ứng.

Payload không còn trong allocated filesystem files, nhưng còn trong Linux tmpfs
page-cache. Dùng Volatility3:

```bash
vol -q -o recovered \
  -f mem.raw \
  -s /path/to/vol3-symbols \
  linux.pagecache.RecoverFs --tmpfs-only
```

Trong tarball được khôi phục có:

```text
.../tmp/.gnome-scache
```

Đây là ELF 64-bit khoảng 64 MiB, chứa .NET bundle. Có thể kiểm tra:

```bash
file gnome-scache
```

Tìm embedded `gnome-cache-helper.dll`, sau đó dùng `monodis`:

```bash
monodis gnome-cache-helper.dll > helper.il
```

Static constructor của `Program` chứa:

```text
Key = ASCII("Br0nn3rB4k3ryK3y")
IV  = ASCII("CTF2026BrunnerIV")
```

Macro/payload có nhiều decoy như `.cache-helper`, `gnome-cache-helper.desktop`
và `sleep infinity`; các decoy này không phải flag.

## 3. Giải mã ciphertext

```bash
openssl enc -d -aes-128-cbc \
  -K 4272306e6e337242346b3372794b3379 \
  -iv 435446323032364272756e6e65724956 \
  -in ciphertext.bin
```

Output:

```text
brunner{h1dd3n_1ngr3d13nts_1n_th3_r3c1p3}
```

## Chạy solve script

`solve.py` tự động:

1. Dùng `fls`/`icat` tìm và trích xuất ODS từ `disk.E01`.
2. Parse hai token trong `meta.xml` và Base64-decode ciphertext.
3. Chuyển `mem.dump` thành raw physical-memory layer.
4. Gọi Volatility3 `linux.pagecache.RecoverFs --tmpfs-only`.
5. Tìm `/tmp/.gnome-scache`, trích embedded helper DLL.
6. Lấy AES key/IV và giải mã flag bằng `openssl`.

Ví dụ:

```bash
python3 solve.py \
  --disk disk.E01 \
  --mem mem.dump \
  --symbols /path/to/vol3-symbols \
  --vol /path/to/vol
```

Nếu đã carve sẵn hai file thì có thể chạy nhanh hơn:

```bash
python3 solve.py \
  --ods results-from-judges.ods \
  --payload gnome-scache
```

ISF symbol directory phải khớp kernel banner trong memory:

```text
Linux 6.12.94+deb13-amd64
```

