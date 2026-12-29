#include "wasm-rt.h"
#include <stdlib.h>
#include <stdio.h>

u32 wasm_rt_call_stack_depth = 0;

// Hàm xử lý lỗi (Trap) -> In lỗi và thoát chương trình
void wasm_rt_trap(wasm_rt_trap_t code) {
    const char* msg = "UNKNOWN";
    switch (code) {
        case WASM_RT_TRAP_OOB: msg = "Out of bounds"; break;
        case WASM_RT_TRAP_INT_OVERFLOW: msg = "Integer overflow"; break;
        case WASM_RT_TRAP_DIV_BY_ZERO: msg = "Divide by zero"; break;
        case WASM_RT_TRAP_INVALID_CONVERSION: msg = "Invalid conversion"; break;
        case WASM_RT_TRAP_UNREACHABLE: msg = "Unreachable"; break;
        case WASM_RT_TRAP_CALL_INDIRECT: msg = "Invalid call_indirect"; break;
        case WASM_RT_TRAP_EXHAUSTION: msg = "Stack exhaustion"; break;
        default: break;
    }
    fprintf(stderr, "WASM TRAP: %s\n", msg);
    exit(1);
}

// Cấp phát bộ nhớ
void wasm_rt_allocate_memory(wasm_rt_memory_t* memory, u32 initial_pages, u32 max_pages, bool is64) {
    memory->pages = initial_pages;
    memory->max_pages = max_pages;
    memory->size = initial_pages * 65536; // 1 trang Wasm = 64KB
    memory->data = calloc(memory->size, 1);
    if (!memory->data) {
        fprintf(stderr, "OOM: Failed to allocate memory\n");
        exit(1);
    }
}

// Cấp phát bảng hàm
void wasm_rt_allocate_funcref_table(wasm_rt_funcref_table_t* table, u32 elements, u32 max_elements) {
    table->size = elements;
    table->max_size = max_elements;
    table->data = calloc(table->size, sizeof(wasm_rt_funcref_t));
}

// Cấp phát bảng extern (dù bài này có thể không dùng nhưng cứ thêm cho đủ)
void wasm_rt_allocate_externref_table(wasm_rt_externref_table_t* table, u32 elements, u32 max_elements) {
    table->size = elements;
    table->max_size = max_elements;
    table->data = calloc(table->size, sizeof(wasm_rt_externref_t));
}

// Giải phóng bộ nhớ
void wasm_rt_free_memory(wasm_rt_memory_t* memory) {
    if (memory->data) free(memory->data);
}

void wasm_rt_free_funcref_table(wasm_rt_funcref_table_t* table) {
    if (table->data) free(table->data);
}

void wasm_rt_free_externref_table(wasm_rt_externref_table_t* table) {
    if (table->data) free(table->data);
}

bool wasm_rt_is_initialized(void) {
    return true;
}