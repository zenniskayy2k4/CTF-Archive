#ifndef WASM_RT_H_
#define WASM_RT_H_

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

// 1. Định nghĩa các kiểu dữ liệu cơ bản
typedef uint8_t u8;
typedef int8_t s8;
typedef uint16_t u16;
typedef int16_t s16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;
typedef int64_t s64;
typedef float f32;
typedef double f64;

// 2. [QUAN TRỌNG] Thêm Enum định nghĩa kiểu dữ liệu Wasm (Sửa lỗi wasm_rt_type_t)
typedef enum {
  WASM_RT_I32,
  WASM_RT_I64,
  WASM_RT_F32,
  WASM_RT_F64,
  WASM_RT_FUNCREF,
  WASM_RT_EXTERNREF,
} wasm_rt_type_t;

// 3. Macro hỗ trợ
#ifndef LIKELY
#if defined(__GNUC__) || defined(__clang__)
#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define LIKELY(x) (x)
#define UNLIKELY(x) (x)
#endif
#endif

// 4. Các cấu trúc bộ nhớ
typedef struct {
  u8* data;
  u32 size;
  u32 pages;
  u32 max_pages;
} wasm_rt_memory_t;

// Định nghĩa kiểu chuỗi chữ ký hàm
typedef const char* wasm_rt_func_type_t;

// Định nghĩa con trỏ hàm
typedef void (*wasm_rt_function_ptr_t)(void);
typedef void (*wasm_rt_tailcallee_t)(void);

// 5. [QUAN TRỌNG] Sửa lại cấu trúc bảng hàm (Func Table)
// Trước đó để u32 func_type bị sai, phải đổi thành wasm_rt_func_type_t
typedef struct {
  wasm_rt_func_type_t func_type; // Sửa từ u32 thành const char*
  wasm_rt_function_ptr_t func;
  wasm_rt_tailcallee_t func_tailcallee;
  void* module_instance;
} wasm_rt_funcref_t;

typedef struct {
  wasm_rt_funcref_t* data;
  u32 size;
  u32 max_size;
} wasm_rt_funcref_table_t;

// Extern Ref
typedef void* wasm_rt_externref_t;
typedef struct {
  wasm_rt_externref_t* data;
  u32 size;
  u32 max_size;
} wasm_rt_externref_table_t;

// 6. Các mã lỗi Trap
typedef enum {
  WASM_RT_TRAP_NONE,
  WASM_RT_TRAP_OOB,
  WASM_RT_TRAP_INT_OVERFLOW,
  WASM_RT_TRAP_DIV_BY_ZERO,
  WASM_RT_TRAP_INVALID_CONVERSION,
  WASM_RT_TRAP_UNREACHABLE,
  WASM_RT_TRAP_CALL_INDIRECT,
  WASM_RT_TRAP_EXHAUSTION,
} wasm_rt_trap_t;

extern u32 wasm_rt_call_stack_depth;
#define WASM_RT_MAX_CALL_STACK_DEPTH 500

// 7. Khai báo hàm Runtime
void wasm_rt_trap(wasm_rt_trap_t code);
void wasm_rt_allocate_memory(wasm_rt_memory_t* memory, u32 initial_pages, u32 max_pages, bool is64);
void wasm_rt_allocate_funcref_table(wasm_rt_funcref_table_t* table, u32 elements, u32 max_elements);
void wasm_rt_allocate_externref_table(wasm_rt_externref_table_t* table, u32 elements, u32 max_elements);
void wasm_rt_free_memory(wasm_rt_memory_t* memory);
void wasm_rt_free_funcref_table(wasm_rt_funcref_table_t* table);
void wasm_rt_free_externref_table(wasm_rt_externref_table_t* table);
bool wasm_rt_is_initialized(void);

static inline void wasm_rt_memcpy(void* dest, const void* src, size_t n) {
  memcpy(dest, src, n);
}

// Giá trị null mặc định
static const wasm_rt_funcref_t wasm_rt_funcref_null_value = {NULL, NULL, NULL, NULL};
static const wasm_rt_externref_t wasm_rt_externref_null_value = NULL;

#ifdef __cplusplus
}
#endif

#endif // WASM_RT_H_