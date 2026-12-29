# CTF Write-up: Amnesia (Misc / Reverse Engineering / Memory Forensics)

## 📝 Tóm tắt bài toán (TL;DR)

Chương trình mục tiêu (`chal`) thực hiện hành vi đọc file `/flag`, xóa trắng nội dung file trên đĩa (wiper), rải (spray) 64 bản copy của flag vào RAM (anonymous memory), sau đó tự sát. Nhiệm vụ của chúng ta là phải trích xuất cờ trực tiếp từ file ánh xạ bộ nhớ `/proc/kcore` bằng một công cụ C tự viết được tối ưu hóa tối đa về dung lượng để không ghi đè mất dấu vết trên RAM máy ảo.

---

## 🔍 Giai đoạn 1: Vượt ngục lấy mẫu (Extracting the Binary)

Khi kết nối vào server qua `nc 10.42.77.10 1337`, chúng ta nhận được một shell BusyBox bị cắt giảm nghiêm trọng. Trong thư mục gốc có một file thực thi tên `chal` (khoảng 777KB).
Vì Netcat không hỗ trợ truyền file nhị phân trực tiếp và terminal không đủ bộ đệm để copy toàn bộ nội dung Base64, việc trích xuất file được tự động hóa bằng script `pwntools`:

```python
# Script tải file chal qua netcat
from pwn import *
import base64

r = remote('10.42.77.10', 1337)
r.recvuntil(b'/ # ')
r.sendline(b'base64 chal')
r.recvline()

b64_data = r.recvuntil(b'/ # ', drop=True)
with open('chal', 'wb') as f:
    f.write(base64.b64decode(b64_data))
r.close()

```

## ⚙️ Giai đoạn 2: Dịch ngược (Reverse Engineering)

Đưa `chal` vào Ghidra, ta nhận thấy đây là một file C được liên kết tĩnh (statically linked). Bỏ qua các hàm thư viện `glibc` khổng lồ, logic cốt lõi nằm ở hàm `main` tiết lộ nguyên nhân của chứng "Mất trí nhớ":

1. **Wiper (Xóa dấu vết trên đĩa):** Chương trình mở `/flag`, đọc dữ liệu, sau đó cấp phát một vùng nhớ toàn byte `0x00` và ghi đè ngược lại vào `/flag` để xóa sạch nội dung vật lý.
2. **Memory Spraying (Phân tán trên RAM):**
```c
for (int i = 0; i < 64; i++) {
    void *page = mmap64(0, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    strncpy(page, flag_buffer, 64);
}

```


Chương trình tạo 64 trang bộ nhớ ảo (mỗi trang 4KB) và copy flag vào đó. Cuối cùng nó gọi `unlink("/flag")` để phi tang.

## 🕵️‍♂️ Giai đoạn 3: Phân tích bộ nhớ (Memory Forensics)

Mục tiêu chuyển sang việc đọc RAM vật lý.

* Lệnh đọc `/dev/mem` thất bại do cơ chế bảo vệ `CONFIG_STRICT_DEVMEM` của kernel.
* Lệnh `strings /proc/kcore` gây treo máy do kích thước bộ nhớ ảo của file này lên tới hàng chục Terabyte, gây cạn kiệt tài nguyên CPU/RAM khi quét tuyến tính.
* *Rabbit Hole:* Quá trình khởi động có load một driver lạ tên `faux_driver`. Tuy nhiên sau khi đào sâu vào sysfs (`/sys/devices/faux`), ta xác định đây chỉ là một tính năng giả lập vô hại của Linux, không chứa dữ liệu.

## 🛠️ Giai đoạn 4: Chế tạo vũ khí tối thượng (The Custom Scanner)

Để đọc `/proc/kcore` an toàn, cần viết một chương trình C parse trực tiếp cấu trúc ELF Header của file này, tìm đến các phân vùng `PT_LOAD` (RAM thực) và quét theo từng khối nhỏ. Quá trình phát triển tool gặp 3 rào cản lớn:

**1. OOM & Segmentation Fault:** * *Lỗi:* Đọc `/proc/kcore` bằng `fread`/chuẩn buffer hoặc cấp phát `malloc` quá lớn gây tràn bộ nhớ.

* *Cách giải quyết:* Dùng Raw Syscall (`open`, `read`, `lseek`), cấp phát động cho mảng header (`phnum * 56`) và đọc cuốn chiếu từng khối 4KB (khớp với Page Size của kernel).

**2. Tool tự quét trúng chính mình (Self-referential False Positive):**

* *Lỗi:* Tool in ra chính chuỗi `RMCTF{` nằm trong phần `.rodata` của nó.
* *Cách giải quyết:* Băm nhỏ chuỗi so sánh ra từng ký tự rời rạc để đánh lừa quá trình biên dịch:
`if(buf[j]=='R' && buf[j+1]=='M' && buf[j+2]=='C'...)`

**3. Phá hủy hiện trường (Crime Scene Destroyed):**

* *Lỗi:* Máy ảo CTF có RAM cực nhỏ (~32-64MB). Khi dùng Python ném file nhị phân nặng gần 1MB qua đường truyền, OS phải trưng dụng RAM làm buffer, vô tình ghi đè nát 256KB vùng nhớ chứa Flag. Tool báo "Quét xong" nhưng không thấy cờ.
* *Cách giải quyết:* Reset lại instance để lấy RAM sạch. Ép cân chương trình C bằng trình biên dịch `musl-gcc` kết hợp cờ tối ưu dung lượng cực độ (`-Os -s`). Kích thước file giảm từ **~1MB xuống còn vỏn vẹn 15KB**, đảm bảo không làm xáo trộn hiện trường RAM.

## 🚀 Giai đoạn 5: Khai hỏa (Execution)

Mã nguồn công cụ quét RAM (`scanner.c`):

```c
#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE
#define _FILE_OFFSET_BITS 64
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>

int main() {
    int fd = open("/proc/kcore", O_RDONLY);
    uint8_t ehdr[64];
    read(fd, ehdr, 64);
    uint64_t phoff = *(uint64_t*)(ehdr + 32);
    uint16_t phnum = *(uint16_t*)(ehdr + 56);
    
    uint8_t *phdrs = malloc(56 * phnum);
    lseek(fd, phoff, SEEK_SET);
    read(fd, phdrs, 56 * phnum);
    
    char buf[4096];
    for(int i = 0; i < phnum; i++) {
        uint32_t ptype = *(uint32_t*)(phdrs + i*56);
        uint64_t offset = *(uint64_t*)(phdrs + i*56 + 8);
        uint64_t filesz = *(uint64_t*)(phdrs + i*56 + 32);
        
        if(ptype == 1 && filesz > 0 && filesz < 0x10000000000) {
            printf("[+] Dang quet segment %d (size: %lu bytes)...\n", i, filesz);
            lseek(fd, offset, SEEK_SET);
            uint64_t remaining = filesz;
            
            while(remaining > 0) {
                uint64_t to_read = remaining > 4096 ? 4096 : remaining;
                ssize_t rb = read(fd, buf, to_read);
                if(rb <= 0) break;
                
                if(rb >= 7) {
                    for(ssize_t j=0; j<=rb-7; j++) {
                        if((buf[j]=='R' && buf[j+1]=='M' && buf[j+2]=='C' && buf[j+3]=='T' && buf[j+4]=='F' && buf[j+5]=='{') || 
                           (buf[j]=='R' && buf[j+1]=='A' && buf[j+2]=='M' && buf[j+3]=='{')) {
                            printf("\n>>> FLAG FOUND: ");
                            while(buf[j]!='}' && buf[j]!='\0' && j<rb) putchar(buf[j++]);
                            if(j<rb && buf[j]=='}') putchar('}');
                            printf(" <<<\n\n");
                            exit(0);
                        }
                    }
                }
                remaining -= rb;
            }
        }
    }
    return 0;
}

```

Script bơm payload siêu tốc lên server:

```python
from pwn import *
import base64

context.log_level = 'info'

with open('scanner', 'rb') as f:
    b64_data = base64.b64encode(f.read()).decode()

r = remote('10.42.77.10', 1337)
r.recvuntil(b'# ')

log.info(f"Đang gửi {len(b64_data)} bytes dữ liệu...")
r.sendline(b"cat << 'EOF' > scan.b64")

chunk_size = 512
for i in range(0, len(b64_data), chunk_size):
    r.sendline(b64_data[i:i+chunk_size].encode())
    
r.sendline(b"EOF")
r.recvuntil(b'# ')

r.sendline(b'base64 -d scan.b64 > scanner')
r.sendline(b'chmod +x scanner')
r.sendline(b'./scanner')
r.interactive()

```

Chạy script trên môi trường sạch, tool quét chính xác Segment số 1 và lôi cờ ra từ cõi chết:
**`RMCTF{1_kn3w_1_f0rg07_50m37h1n6}`**