## Write-up: A real world ransomware case

### Root cause: Double encryption bug

File bị mã hóa **2 lần** bởi ransomware (có thể do script chạy 2 lần trên cùng folder). Metadata của mỗi layer được append vào cuối file:

```
[encrypted_data (1,593,798 bytes)] [meta_inner (0x418 bytes)] [meta_outer (0x418 bytes)]
```

Decryptor chỉ đọc metadata **cuối cùng** (outer), decrypt xong thì `truncate` file về `data_size`. Thao tác truncate này **xóa mất inner metadata** → decryptor không thể decrypt layer thứ nhất → file vẫn corrupt.

### Kỹ thuật mã hóa

Custom **ChaCha20 variant** nhúng thẳng vào binary:
- Constants không chuẩn: `@tt@`, `r%#c`, `0l00`, `r%#c`
- **9 double-rounds** (thay vì 10 của chuẩn)
- Dùng SAR (arithmetic right shift) thay vì SHR trong rotation
- Stream cipher liên tục, không reset counter giữa các chunk
- Chỉ mã hóa những chunk mà `cycle_index ≤ fraction` (tiết kiệm thời gian)

### Quy trình giải mã

1. **Trích RSA-4096 private key** từ `dump_1.bin` tại offset `0x8d60` (hex-encoded DER)
2. **RSA decrypt** cả hai metadata block để lấy key/nonce:
   - Outer: key=`607a12d1...`, nonce=`d0629fe3...`, fraction=10
   - Inner: key=`2cc47984...`, nonce=`46794038...`, fraction=5
3. **Chạy decryptor binary** (dump_1.bin) 2 lần:
   - Lần 1: decrypt outer layer từ `.attacker` → file vẫn còn inner encryption
   - Lần 2: ghép lại inner metadata, đổi tên `.attacker`, decrypt inner layer → PDF gốc