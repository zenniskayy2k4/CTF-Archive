#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

uint8_t fold(uint64_t val) {
    uint8_t res = 0;
    for(int i = 0; i < 8; i++) {
        res ^= (val & 0xFF);
        val >>= 8;
    }
    return res;
}

int main() {
    FILE *f = fopen("extracted.luac", "rb");
    if(!f) { 
        printf("[-] Không tìm thấy file extracted.luac\n"); 
        return 1; 
    }
    
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    uint8_t *data = malloc(size);
    fread(data, 1, size, f);
    fclose(f);

    uint64_t *ints = malloc((size - 7) * sizeof(uint64_t));
    long num_ints = 0;
    for(long i = 0; i < size - 7; i++) {
        memcpy(&ints[num_ints++], data + i, 8);
    }

    // Toàn bộ 15 trạng thái bạn lấy được từ file patched
    uint8_t seq[15] = {0x0e, 0xb2, 0x03, 0xa1, 0x37, 0xba, 0x70, 0x7d, 0x9e, 0x87, 0x08, 0xb0, 0xd2, 0xb6, 0x91};

    printf("[*] Đã nạp %ld số nguyên. Đang càn quét 54 nghìn tỷ tổ hợp...\n", num_ints);

    for(long i = 0; i < num_ints; i++) {
        uint64_t c = ints[i];
        if(fold(c) != seq[0]) continue;

        for(long j = 0; j < num_ints; j++) {
            uint64_t a = ints[j];
            uint64_t s = c;
            int match = 1;
            
            // Ép kiểm tra khắt khe cả 15 trạng thái
            for(int m = 1; m < 15; m++) {
                s = s * a + c;
                if(fold(s) != seq[m]) {
                    match = 0; break;
                }
            }

            if(match) {
                printf("\n[+] ĐÃ TÌM THẤY CHÌA KHÓA THẬT CỦA TÁC GIẢ:\n");
                printf("    A = %lu\n    C = %lu\n", a, c);
                
                uint64_t seed = 0;
                uint8_t DAT[15] = {0x64, 0x0d, 0xae, 0xf1, 0xbe, 0x1f, 0x6c, 0xf5, 0x38, 0x01, 0xf3, 0xe5, 0x07, 0xe0, 0x98};
                
                printf("\n[*] Đang tua nhanh máy ảo để lấy Flag...\n[+] FLAG CHÍNH THỨC: ");
                for(int k = 0; k < 15; k++) {
                    for(long step = 0; step < 1118344; step++) {
                        seed = seed * a + c;
                    }
                    printf("%c", DAT[k] ^ fold(seed));
                }
                printf("\n\n");
                
                free(data);
                free(ints);
                return 0;
            }
        }
    }
    
    printf("[-] Không tìm thấy khóa.\n");
    return 0;
}