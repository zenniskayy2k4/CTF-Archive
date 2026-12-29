#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "challenge.h" 
// Không cần include wasm-rt.h ở đây vì challenge.h đã include nó rồi

int main(int argc, char** argv) {
    w2c_challenge instance;
    
    // 1. Khởi tạo
    wasm2c_challenge_instantiate(&instance);
    w2c_challenge_0x5F_wasm_call_ctors(&instance);

    // 2. Input test
    const char* input_flag = "upCTF{AAAAAAAAAAAAAAAAAAAAAAAAAAAAA}"; 
    if (argc > 1) input_flag = argv[1];

    printf("Testing: %s\n", input_flag);

    // 3. Copy input vào bộ nhớ ảo (Offset 1024)
    u32 ptr = 1024; 
    size_t len = strlen(input_flag);
    if (ptr + len >= instance.w2c_memory.size) return 1;
    
    // Reset vùng nhớ trước khi copy (để tránh nhiễu)
    memset(instance.w2c_memory.data + ptr, 0, 100);
    memcpy(instance.w2c_memory.data + ptr, input_flag, len); // Không copy null byte vào tính toán nếu không cần thiết, nhưng Wasm thường xử lý theo length

    // 4. Chạy hàm check
    // Lưu ý: Hàm check_flag trong file C gốc có thể nhận tham số là pointer
    // Hãy đảm bảo bạn gọi đúng signature. 
    // Dựa vào file C bạn gửi: u32 w2c_challenge_check_flag(w2c_challenge* instance, u32 var_p0);
    w2c_challenge_check_flag(&instance, ptr);

    // Dọn dẹp
    wasm2c_challenge_free(&instance);
    return 0;
}