#include <stdio.h>
#include <assert.h>
#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#if defined(__MINGW32__)
#include <malloc.h>
#elif defined(_MSC_VER)
#include <intrin.h>
#include <malloc.h>
#define alloca _alloca
#elif defined(__FreeBSD__) || defined(__OpenBSD__)
#include <stdlib.h>
#else
#include <alloca.h>
#endif

#include "challenge.h"

#define TRAP(x) (wasm_rt_trap(WASM_RT_TRAP_##x), 0)

#if WASM_RT_USE_STACK_DEPTH_COUNT
#define FUNC_PROLOGUE                                            \
  if (++wasm_rt_call_stack_depth > WASM_RT_MAX_CALL_STACK_DEPTH) \
    TRAP(EXHAUSTION);

#define FUNC_EPILOGUE --wasm_rt_call_stack_depth
#else
#define FUNC_PROLOGUE

#define FUNC_EPILOGUE
#endif

#define UNREACHABLE TRAP(UNREACHABLE)

static inline bool func_types_eq(const wasm_rt_func_type_t a,
                                 const wasm_rt_func_type_t b) {
  return (a == b) || LIKELY(a && b && !memcmp(a, b, 32));
}

#define CHECK_CALL_INDIRECT(table, ft, x)                \
  (LIKELY((x) < table.size && table.data[x].func &&      \
          func_types_eq(ft, table.data[x].func_type)) || \
   TRAP(CALL_INDIRECT))

#define DO_CALL_INDIRECT(table, t, x, ...) ((t)table.data[x].func)(__VA_ARGS__)

#define CALL_INDIRECT(table, t, ft, x, ...) \
  (CHECK_CALL_INDIRECT(table, ft, x),       \
   DO_CALL_INDIRECT(table, t, x, __VA_ARGS__))

#ifdef SUPPORT_MEMORY64
#define RANGE_CHECK(mem, offset, len)              \
  do {                                             \
    uint64_t res;                                  \
    if (__builtin_add_overflow(offset, len, &res)) \
      TRAP(OOB);                                   \
    if (UNLIKELY(res > mem->size))                 \
      TRAP(OOB);                                   \
  } while (0);
#else
#define RANGE_CHECK(mem, offset, len)               \
  if (UNLIKELY(offset + (uint64_t)len > mem->size)) \
    TRAP(OOB);
#endif

#if WASM_RT_MEMCHECK_GUARD_PAGES
#define MEMCHECK(mem, a, t)
#else
#define MEMCHECK(mem, a, t) RANGE_CHECK(mem, a, sizeof(t))
#endif

#ifdef __GNUC__
#define FORCE_READ_INT(var) __asm__("" ::"r"(var));
// Clang on Mips requires "f" constraints on floats
// See https://github.com/llvm/llvm-project/issues/64241
#if defined(__clang__) && \
    (defined(mips) || defined(__mips__) || defined(__mips))
#define FORCE_READ_FLOAT(var) __asm__("" ::"f"(var));
#else
#define FORCE_READ_FLOAT(var) __asm__("" ::"r"(var));
#endif
#else
#define FORCE_READ_INT(var)
#define FORCE_READ_FLOAT(var)
#endif

#if WABT_BIG_ENDIAN
static inline void load_data(void* dest, const void* src, size_t n) {
  if (!n) {
    return;
  }
  size_t i = 0;
  u8* dest_chars = dest;
  wasm_rt_memcpy(dest, src, n);
  for (i = 0; i < (n >> 1); i++) {
    u8 cursor = dest_chars[i];
    dest_chars[i] = dest_chars[n - i - 1];
    dest_chars[n - i - 1] = cursor;
  }
}
#define LOAD_DATA(m, o, i, s)                   \
  do {                                          \
    RANGE_CHECK((&m), m.size - o - s, s);       \
    load_data(&(m.data[m.size - o - s]), i, s); \
  } while (0)
#define DEFINE_LOAD(name, t1, t2, t3, force_read)                      \
  static inline t3 name(wasm_rt_memory_t* mem, u64 addr) {             \
    MEMCHECK(mem, addr, t1);                                           \
    t1 result;                                                         \
    wasm_rt_memcpy(&result, &mem->data[mem->size - addr - sizeof(t1)], \
                   sizeof(t1));                                        \
    force_read(result);                                                \
    return (t3)(t2)result;                                             \
  }

#define DEFINE_STORE(name, t1, t2)                                      \
  static inline void name(wasm_rt_memory_t* mem, u64 addr, t2 value) {  \
    MEMCHECK(mem, addr, t1);                                            \
    t1 wrapped = (t1)value;                                             \
    wasm_rt_memcpy(&mem->data[mem->size - addr - sizeof(t1)], &wrapped, \
                   sizeof(t1));                                         \
  }
#else
static inline void load_data(void* dest, const void* src, size_t n) {
  if (!n) {
    return;
  }
  wasm_rt_memcpy(dest, src, n);
}
#define LOAD_DATA(m, o, i, s)      \
  do {                             \
    RANGE_CHECK((&m), o, s);       \
    load_data(&(m.data[o]), i, s); \
  } while (0)
#define DEFINE_LOAD(name, t1, t2, t3, force_read)          \
  static inline t3 name(wasm_rt_memory_t* mem, u64 addr) { \
    MEMCHECK(mem, addr, t1);                               \
    t1 result;                                             \
    wasm_rt_memcpy(&result, &mem->data[addr], sizeof(t1)); \
    force_read(result);                                    \
    return (t3)(t2)result;                                 \
  }

#define DEFINE_STORE(name, t1, t2)                                     \
  static inline void name(wasm_rt_memory_t* mem, u64 addr, t2 value) { \
    MEMCHECK(mem, addr, t1);                                           \
    t1 wrapped = (t1)value;                                            \
    wasm_rt_memcpy(&mem->data[addr], &wrapped, sizeof(t1));            \
  }
#endif

DEFINE_LOAD(i32_load, u32, u32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load, u64, u64, u64, FORCE_READ_INT)
DEFINE_LOAD(f32_load, f32, f32, f32, FORCE_READ_FLOAT)
DEFINE_LOAD(f64_load, f64, f64, f64, FORCE_READ_FLOAT)
DEFINE_LOAD(i32_load8_s, s8, s32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load8_s, s8, s64, u64, FORCE_READ_INT)
DEFINE_LOAD(i32_load8_u, u8, u32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load8_u, u8, u64, u64, FORCE_READ_INT)
DEFINE_LOAD(i32_load16_s, s16, s32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load16_s, s16, s64, u64, FORCE_READ_INT)
DEFINE_LOAD(i32_load16_u, u16, u32, u32, FORCE_READ_INT)
DEFINE_LOAD(i64_load16_u, u16, u64, u64, FORCE_READ_INT)
DEFINE_LOAD(i64_load32_s, s32, s64, u64, FORCE_READ_INT)
DEFINE_LOAD(i64_load32_u, u32, u64, u64, FORCE_READ_INT)
DEFINE_STORE(i32_store, u32, u32)
DEFINE_STORE(i64_store, u64, u64)
DEFINE_STORE(f32_store, f32, f32)
DEFINE_STORE(f64_store, f64, f64)
DEFINE_STORE(i32_store8, u8, u32)
DEFINE_STORE(i32_store16, u16, u32)
DEFINE_STORE(i64_store8, u8, u64)
DEFINE_STORE(i64_store16, u16, u64)
DEFINE_STORE(i64_store32, u32, u64)

#if defined(_MSC_VER)

// Adapted from
// https://github.com/nemequ/portable-snippets/blob/master/builtin/builtin.h

static inline int I64_CLZ(unsigned long long v) {
  unsigned long r = 0;
#if defined(_M_AMD64) || defined(_M_ARM)
  if (_BitScanReverse64(&r, v)) {
    return 63 - r;
  }
#else
  if (_BitScanReverse(&r, (unsigned long)(v >> 32))) {
    return 31 - r;
  } else if (_BitScanReverse(&r, (unsigned long)v)) {
    return 63 - r;
  }
#endif
  return 64;
}

static inline int I32_CLZ(unsigned long v) {
  unsigned long r = 0;
  if (_BitScanReverse(&r, v)) {
    return 31 - r;
  }
  return 32;
}

static inline int I64_CTZ(unsigned long long v) {
  if (!v) {
    return 64;
  }
  unsigned long r = 0;
#if defined(_M_AMD64) || defined(_M_ARM)
  _BitScanForward64(&r, v);
  return (int)r;
#else
  if (_BitScanForward(&r, (unsigned int)(v))) {
    return (int)(r);
  }

  _BitScanForward(&r, (unsigned int)(v >> 32));
  return (int)(r + 32);
#endif
}

static inline int I32_CTZ(unsigned long v) {
  if (!v) {
    return 32;
  }
  unsigned long r = 0;
  _BitScanForward(&r, v);
  return (int)r;
}

#define POPCOUNT_DEFINE_PORTABLE(f_n, T)                            \
  static inline u32 f_n(T x) {                                      \
    x = x - ((x >> 1) & (T) ~(T)0 / 3);                             \
    x = (x & (T) ~(T)0 / 15 * 3) + ((x >> 2) & (T) ~(T)0 / 15 * 3); \
    x = (x + (x >> 4)) & (T) ~(T)0 / 255 * 15;                      \
    return (T)(x * ((T) ~(T)0 / 255)) >> (sizeof(T) - 1) * 8;       \
  }

POPCOUNT_DEFINE_PORTABLE(I32_POPCNT, u32)
POPCOUNT_DEFINE_PORTABLE(I64_POPCNT, u64)

#undef POPCOUNT_DEFINE_PORTABLE

#else

#define I32_CLZ(x) ((x) ? __builtin_clz(x) : 32)
#define I64_CLZ(x) ((x) ? __builtin_clzll(x) : 64)
#define I32_CTZ(x) ((x) ? __builtin_ctz(x) : 32)
#define I64_CTZ(x) ((x) ? __builtin_ctzll(x) : 64)
#define I32_POPCNT(x) (__builtin_popcount(x))
#define I64_POPCNT(x) (__builtin_popcountll(x))

#endif

#define DIV_S(ut, min, x, y)                                      \
  ((UNLIKELY((y) == 0))                                           \
       ? TRAP(DIV_BY_ZERO)                                        \
       : (UNLIKELY((x) == min && (y) == -1)) ? TRAP(INT_OVERFLOW) \
                                             : (ut)((x) / (y)))

#define REM_S(ut, min, x, y) \
  ((UNLIKELY((y) == 0))      \
       ? TRAP(DIV_BY_ZERO)   \
       : (UNLIKELY((x) == min && (y) == -1)) ? 0 : (ut)((x) % (y)))

#define I32_DIV_S(x, y) DIV_S(u32, INT32_MIN, (s32)x, (s32)y)
#define I64_DIV_S(x, y) DIV_S(u64, INT64_MIN, (s64)x, (s64)y)
#define I32_REM_S(x, y) REM_S(u32, INT32_MIN, (s32)x, (s32)y)
#define I64_REM_S(x, y) REM_S(u64, INT64_MIN, (s64)x, (s64)y)

#define DIVREM_U(op, x, y) \
  ((UNLIKELY((y) == 0)) ? TRAP(DIV_BY_ZERO) : ((x)op(y)))

#define DIV_U(x, y) DIVREM_U(/, x, y)
#define REM_U(x, y) DIVREM_U(%, x, y)

#define ROTL(x, y, mask) \
  (((x) << ((y) & (mask))) | ((x) >> (((mask) - (y) + 1) & (mask))))
#define ROTR(x, y, mask) \
  (((x) >> ((y) & (mask))) | ((x) << (((mask) - (y) + 1) & (mask))))

#define I32_ROTL(x, y) ROTL(x, y, 31)
#define I64_ROTL(x, y) ROTL(x, y, 63)
#define I32_ROTR(x, y) ROTR(x, y, 31)
#define I64_ROTR(x, y) ROTR(x, y, 63)

#define FMIN(x, y)                                                     \
  ((UNLIKELY((x) != (x)))                                              \
       ? NAN                                                           \
       : (UNLIKELY((y) != (y)))                                        \
             ? NAN                                                     \
             : (UNLIKELY((x) == 0 && (y) == 0)) ? (signbit(x) ? x : y) \
                                                : (x < y) ? x : y)

#define FMAX(x, y)                                                     \
  ((UNLIKELY((x) != (x)))                                              \
       ? NAN                                                           \
       : (UNLIKELY((y) != (y)))                                        \
             ? NAN                                                     \
             : (UNLIKELY((x) == 0 && (y) == 0)) ? (signbit(x) ? y : x) \
                                                : (x > y) ? x : y)

#define TRUNC_S(ut, st, ft, min, minop, max, x)                           \
  ((UNLIKELY((x) != (x)))                                                 \
       ? TRAP(INVALID_CONVERSION)                                         \
       : (UNLIKELY(!((x)minop(min) && (x) < (max)))) ? TRAP(INT_OVERFLOW) \
                                                     : (ut)(st)(x))

#define I32_TRUNC_S_F32(x) \
  TRUNC_S(u32, s32, f32, (f32)INT32_MIN, >=, 2147483648.f, x)
#define I64_TRUNC_S_F32(x) \
  TRUNC_S(u64, s64, f32, (f32)INT64_MIN, >=, (f32)INT64_MAX, x)
#define I32_TRUNC_S_F64(x) \
  TRUNC_S(u32, s32, f64, -2147483649., >, 2147483648., x)
#define I64_TRUNC_S_F64(x) \
  TRUNC_S(u64, s64, f64, (f64)INT64_MIN, >=, (f64)INT64_MAX, x)

#define TRUNC_U(ut, ft, max, x)                                          \
  ((UNLIKELY((x) != (x)))                                                \
       ? TRAP(INVALID_CONVERSION)                                        \
       : (UNLIKELY(!((x) > (ft)-1 && (x) < (max)))) ? TRAP(INT_OVERFLOW) \
                                                    : (ut)(x))

#define I32_TRUNC_U_F32(x) TRUNC_U(u32, f32, 4294967296.f, x)
#define I64_TRUNC_U_F32(x) TRUNC_U(u64, f32, (f32)UINT64_MAX, x)
#define I32_TRUNC_U_F64(x) TRUNC_U(u32, f64, 4294967296., x)
#define I64_TRUNC_U_F64(x) TRUNC_U(u64, f64, (f64)UINT64_MAX, x)

#define TRUNC_SAT_S(ut, st, ft, min, smin, minop, max, smax, x) \
  ((UNLIKELY((x) != (x)))                                       \
       ? 0                                                      \
       : (UNLIKELY(!((x)minop(min))))                           \
             ? smin                                             \
             : (UNLIKELY(!((x) < (max)))) ? smax : (ut)(st)(x))

#define I32_TRUNC_SAT_S_F32(x)                                            \
  TRUNC_SAT_S(u32, s32, f32, (f32)INT32_MIN, INT32_MIN, >=, 2147483648.f, \
              INT32_MAX, x)
#define I64_TRUNC_SAT_S_F32(x)                                              \
  TRUNC_SAT_S(u64, s64, f32, (f32)INT64_MIN, INT64_MIN, >=, (f32)INT64_MAX, \
              INT64_MAX, x)
#define I32_TRUNC_SAT_S_F64(x)                                        \
  TRUNC_SAT_S(u32, s32, f64, -2147483649., INT32_MIN, >, 2147483648., \
              INT32_MAX, x)
#define I64_TRUNC_SAT_S_F64(x)                                              \
  TRUNC_SAT_S(u64, s64, f64, (f64)INT64_MIN, INT64_MIN, >=, (f64)INT64_MAX, \
              INT64_MAX, x)

#define TRUNC_SAT_U(ut, ft, max, smax, x)               \
  ((UNLIKELY((x) != (x))) ? 0                           \
                          : (UNLIKELY(!((x) > (ft)-1))) \
                                ? 0                     \
                                : (UNLIKELY(!((x) < (max)))) ? smax : (ut)(x))

#define I32_TRUNC_SAT_U_F32(x) \
  TRUNC_SAT_U(u32, f32, 4294967296.f, UINT32_MAX, x)
#define I64_TRUNC_SAT_U_F32(x) \
  TRUNC_SAT_U(u64, f32, (f32)UINT64_MAX, UINT64_MAX, x)
#define I32_TRUNC_SAT_U_F64(x) TRUNC_SAT_U(u32, f64, 4294967296., UINT32_MAX, x)
#define I64_TRUNC_SAT_U_F64(x) \
  TRUNC_SAT_U(u64, f64, (f64)UINT64_MAX, UINT64_MAX, x)

#define DEFINE_REINTERPRET(name, t1, t2)         \
  static inline t2 name(t1 x) {                  \
    t2 result;                                   \
    wasm_rt_memcpy(&result, &x, sizeof(result)); \
    return result;                               \
  }

DEFINE_REINTERPRET(f32_reinterpret_i32, u32, f32)
DEFINE_REINTERPRET(i32_reinterpret_f32, f32, u32)
DEFINE_REINTERPRET(f64_reinterpret_i64, u64, f64)
DEFINE_REINTERPRET(i64_reinterpret_f64, f64, u64)

static float quiet_nanf(float x) {
  uint32_t tmp;
  wasm_rt_memcpy(&tmp, &x, 4);
  tmp |= 0x7fc00000lu;
  wasm_rt_memcpy(&x, &tmp, 4);
  return x;
}

static double quiet_nan(double x) {
  uint64_t tmp;
  wasm_rt_memcpy(&tmp, &x, 8);
  tmp |= 0x7ff8000000000000llu;
  wasm_rt_memcpy(&x, &tmp, 8);
  return x;
}

static double wasm_quiet(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return x;
}

static float wasm_quietf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return x;
}

static double wasm_floor(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return floor(x);
}

static float wasm_floorf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return floorf(x);
}

static double wasm_ceil(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return ceil(x);
}

static float wasm_ceilf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return ceilf(x);
}

static double wasm_trunc(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return trunc(x);
}

static float wasm_truncf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return truncf(x);
}

static float wasm_nearbyintf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return nearbyintf(x);
}

static double wasm_nearbyint(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return nearbyint(x);
}

static float wasm_fabsf(float x) {
  if (UNLIKELY(isnan(x))) {
    uint32_t tmp;
    wasm_rt_memcpy(&tmp, &x, 4);
    tmp = tmp & ~(1UL << 31);
    wasm_rt_memcpy(&x, &tmp, 4);
    return x;
  }
  return fabsf(x);
}

static double wasm_fabs(double x) {
  if (UNLIKELY(isnan(x))) {
    uint64_t tmp;
    wasm_rt_memcpy(&tmp, &x, 8);
    tmp = tmp & ~(1ULL << 63);
    wasm_rt_memcpy(&x, &tmp, 8);
    return x;
  }
  return fabs(x);
}

static double wasm_sqrt(double x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nan(x);
  }
  return sqrt(x);
}

static float wasm_sqrtf(float x) {
  if (UNLIKELY(isnan(x))) {
    return quiet_nanf(x);
  }
  return sqrtf(x);
}

static inline void memory_fill(wasm_rt_memory_t* mem, u32 d, u32 val, u32 n) {
  RANGE_CHECK(mem, d, n);
  memset(mem->data + d, val, n);
}

static inline void memory_copy(wasm_rt_memory_t* dest,
                               const wasm_rt_memory_t* src,
                               u32 dest_addr,
                               u32 src_addr,
                               u32 n) {
  RANGE_CHECK(dest, dest_addr, n);
  RANGE_CHECK(src, src_addr, n);
  memmove(dest->data + dest_addr, src->data + src_addr, n);
}

static inline void memory_init(wasm_rt_memory_t* dest,
                               const u8* src,
                               u32 src_size,
                               u32 dest_addr,
                               u32 src_addr,
                               u32 n) {
  if (UNLIKELY(src_addr + (uint64_t)n > src_size))
    TRAP(OOB);
  LOAD_DATA((*dest), dest_addr, src + src_addr, n);
}

typedef struct {
  enum { RefFunc, RefNull, GlobalGet } expr_type;
  wasm_rt_func_type_t type;
  wasm_rt_function_ptr_t func;
  wasm_rt_tailcallee_t func_tailcallee;
  size_t module_offset;
} wasm_elem_segment_expr_t;

static inline void funcref_table_init(wasm_rt_funcref_table_t* dest,
                                      const wasm_elem_segment_expr_t* src,
                                      u32 src_size,
                                      u32 dest_addr,
                                      u32 src_addr,
                                      u32 n,
                                      void* module_instance) {
  if (UNLIKELY(src_addr + (uint64_t)n > src_size))
    TRAP(OOB);
  if (UNLIKELY(dest_addr + (uint64_t)n > dest->size))
    TRAP(OOB);
  for (u32 i = 0; i < n; i++) {
    const wasm_elem_segment_expr_t* const src_expr = &src[src_addr + i];
    wasm_rt_funcref_t* const dest_val = &(dest->data[dest_addr + i]);
    switch (src_expr->expr_type) {
      case RefFunc:
        *dest_val = (wasm_rt_funcref_t){
            src_expr->type, src_expr->func, src_expr->func_tailcallee,
            (char*)module_instance + src_expr->module_offset};
        break;
      case RefNull:
        *dest_val = wasm_rt_funcref_null_value;
        break;
      case GlobalGet:
        *dest_val = **(wasm_rt_funcref_t**)((char*)module_instance +
                                            src_expr->module_offset);
        break;
    }
  }
}

// Currently wasm2c only supports initializing externref tables with ref.null.
static inline void externref_table_init(wasm_rt_externref_table_t* dest,
                                        u32 src_size,
                                        u32 dest_addr,
                                        u32 src_addr,
                                        u32 n) {
  if (UNLIKELY(src_addr + (uint64_t)n > src_size))
    TRAP(OOB);
  if (UNLIKELY(dest_addr + (uint64_t)n > dest->size))
    TRAP(OOB);
  for (u32 i = 0; i < n; i++) {
    dest->data[dest_addr + i] = wasm_rt_externref_null_value;
  }
}

#define DEFINE_TABLE_COPY(type)                                              \
  static inline void type##_table_copy(wasm_rt_##type##_table_t* dest,       \
                                       const wasm_rt_##type##_table_t* src,  \
                                       u32 dest_addr, u32 src_addr, u32 n) { \
    if (UNLIKELY(dest_addr + (uint64_t)n > dest->size))                      \
      TRAP(OOB);                                                             \
    if (UNLIKELY(src_addr + (uint64_t)n > src->size))                        \
      TRAP(OOB);                                                             \
                                                                             \
    memmove(dest->data + dest_addr, src->data + src_addr,                    \
            n * sizeof(wasm_rt_##type##_t));                                 \
  }

DEFINE_TABLE_COPY(funcref)
DEFINE_TABLE_COPY(externref)

#define DEFINE_TABLE_GET(type)                        \
  static inline wasm_rt_##type##_t type##_table_get(  \
      const wasm_rt_##type##_table_t* table, u32 i) { \
    if (UNLIKELY(i >= table->size))                   \
      TRAP(OOB);                                      \
    return table->data[i];                            \
  }

DEFINE_TABLE_GET(funcref)
DEFINE_TABLE_GET(externref)

#define DEFINE_TABLE_SET(type)                                               \
  static inline void type##_table_set(const wasm_rt_##type##_table_t* table, \
                                      u32 i, const wasm_rt_##type##_t val) { \
    if (UNLIKELY(i >= table->size))                                          \
      TRAP(OOB);                                                             \
    table->data[i] = val;                                                    \
  }

DEFINE_TABLE_SET(funcref)
DEFINE_TABLE_SET(externref)

#define DEFINE_TABLE_FILL(type)                                               \
  static inline void type##_table_fill(const wasm_rt_##type##_table_t* table, \
                                       u32 d, const wasm_rt_##type##_t val,   \
                                       u32 n) {                               \
    if (UNLIKELY((uint64_t)d + n > table->size))                              \
      TRAP(OOB);                                                              \
    for (uint32_t i = d; i < d + n; i++) {                                    \
      table->data[i] = val;                                                   \
    }                                                                         \
  }

DEFINE_TABLE_FILL(funcref)
DEFINE_TABLE_FILL(externref)

#if defined(__GNUC__) || defined(__clang__)
#define FUNC_TYPE_DECL_EXTERN_T(x) extern const char* const x
#define FUNC_TYPE_EXTERN_T(x) const char* const x
#define FUNC_TYPE_T(x) static const char* const x
#else
#define FUNC_TYPE_DECL_EXTERN_T(x) extern const char x[]
#define FUNC_TYPE_EXTERN_T(x) const char x[]
#define FUNC_TYPE_T(x) static const char x[]
#endif

#if (__STDC_VERSION__ < 201112L) && !defined(static_assert)
#define static_assert(X) \
  extern int(*assertion(void))[!!sizeof(struct { int x : (X) ? 2 : -1; })];
#endif

#ifdef _MSC_VER
#define WEAK_FUNC_DECL(func, fallback)                             \
  __pragma(comment(linker, "/alternatename:" #func "=" #fallback)) \
                                                                   \
      void                                                         \
      fallback(void** instance_ptr, void* tail_call_stack,         \
               wasm_rt_tailcallee_t* next)
#else
#define WEAK_FUNC_DECL(func, fallback)                                        \
  __attribute__((weak)) void func(void** instance_ptr, void* tail_call_stack, \
                                  wasm_rt_tailcallee_t* next)
#endif

static void w2c_challenge_0x5F_wasm_call_ctors_0(w2c_challenge*);
static void w2c_challenge_f1(w2c_challenge*, u32);
static u32 w2c_challenge_f2(w2c_challenge*);
static void w2c_challenge_f3(w2c_challenge*);
static void w2c_challenge_f4(w2c_challenge*);
static void w2c_challenge_f5(w2c_challenge*);
static void w2c_challenge_f6(w2c_challenge*);
static void w2c_challenge_f7(w2c_challenge*);
static void w2c_challenge_f8(w2c_challenge*);
static void w2c_challenge_f9(w2c_challenge*);
static void w2c_challenge_f10(w2c_challenge*);
static void w2c_challenge_f11(w2c_challenge*);
static void w2c_challenge_f12(w2c_challenge*);
static void w2c_challenge_f13(w2c_challenge*);
static void w2c_challenge_f14(w2c_challenge*);
static void w2c_challenge_f15(w2c_challenge*);
static void w2c_challenge_f16(w2c_challenge*);
static u32 w2c_challenge_check_flag_0(w2c_challenge*, u32);
static u32 w2c_challenge_f18(w2c_challenge*, u32);
static void w2c_challenge_f19(w2c_challenge*, u32);
static void w2c_challenge_f20(w2c_challenge*, u32);
static u32 w2c_challenge_f21(w2c_challenge*);
static void w2c_challenge_f22(w2c_challenge*);
static u32 w2c_challenge_f23(w2c_challenge*, u32);
static void w2c_challenge_f24(w2c_challenge*, u32);
static u32 w2c_challenge_fflush_0(w2c_challenge*, u32);
static void w2c_challenge_emscripten_stack_init_0(w2c_challenge*);
static u32 w2c_challenge_emscripten_stack_get_free_0(w2c_challenge*);
static u32 w2c_challenge_emscripten_stack_get_base_0(w2c_challenge*);
static u32 w2c_challenge_emscripten_stack_get_end_0(w2c_challenge*);
static void w2c_challenge_0x5Femscripten_stack_restore_0(w2c_challenge*, u32);
static u32 w2c_challenge_0x5Femscripten_stack_alloc_0(w2c_challenge*, u32);
static u32 w2c_challenge_emscripten_stack_get_current_0(w2c_challenge*);

FUNC_TYPE_T(w2c_challenge_t0) = "\x36\xa9\xe7\xf1\xc9\x5b\x82\xff\xb9\x97\x43\xe0\xc5\xc4\xce\x95\xd8\x3c\x9a\x43\x0a\xac\x59\xf8\x4e\xf3\xcb\xfa\xb6\x14\x50\x68";
FUNC_TYPE_T(w2c_challenge_t1) = "\xcd\xad\x8f\x6a\xaf\x3e\xd0\x86\xf0\x9a\xd7\xf0\xc7\x0d\x48\x9f\x27\x59\xf3\x8d\x71\xa1\x81\xa8\xcc\x06\x53\x98\x62\x34\xaa\xf5";
FUNC_TYPE_T(w2c_challenge_t2) = "\x72\x95\xc9\x03\x14\x98\x9d\xfa\xa4\x71\xa5\x52\x41\xef\x01\x2b\x0c\x44\x92\x47\x2d\x6a\xf2\x42\x1b\x46\x76\x98\x74\x7e\x94\x3c";
FUNC_TYPE_T(w2c_challenge_t3) = "\x89\x3a\x3d\x2c\x8f\x4d\x7f\x6d\x6c\x9d\x62\x67\x29\xaf\x3d\x44\x39\x8e\xc3\xf3\xe8\x51\xc1\x99\xb9\xdd\x9f\xd5\x3d\x1f\xd3\xe4";
FUNC_TYPE_T(w2c_challenge_t4) = "\x72\xab\x00\xdf\x20\x3d\xce\xa1\xf2\x29\xc7\x9d\x13\x40\x7e\x98\xac\x7d\x41\x4a\x53\x2e\x42\x42\x61\x55\x2e\xaa\xeb\xbe\xc6\x35";
FUNC_TYPE_T(w2c_challenge_t5) = "\x07\x80\x96\x7a\x42\xf7\x3e\xe6\x70\x5c\x2f\xac\x83\xf5\x67\xd2\xa2\xa0\x69\x41\x5f\xf8\xe7\x96\x7f\x23\xab\x00\x03\x5f\x4a\x3c";

static void init_globals(w2c_challenge* instance) {
  instance->w2c_g0 = 65536u;
  instance->w2c_g1 = 0u;
  instance->w2c_g2 = 0u;
}

static const u8 data_segment_data_w2c_challenge_d0[] = {
  0x00, 0x01, 0x04, 0x0d, 0x03, 0x04, 0x05, 0x0a, 0x0b, 0xae, 0x0c, 0x0b, 
  0x0b, 0x23, 0x0c, 0x06, 0x06, 0x08, 0x09, 0xc4, 0x01, 0x09, 0x07, 0x0e, 
  0x0c, 0x01, 0x1c, 0x05, 0x04, 0x0a, 0x25, 0x05, 0x03, 0x53, 0x0b, 0x06, 
  0x06, 0x01, 0x1b, 0x01, 0x05, 0x02, 0x06, 0x0b, 0x0c, 0x00, 0x00, 0x09, 
  0x15, 0x07, 0x03, 0x04, 0x07, 0x03, 0xd6, 0x08, 0x0b, 0x0b, 0x24, 0x00, 
  0x0c, 0x0c, 0x0a, 0x09, 0x03, 0x04, 0x00, 0x04, 0x8f, 0x0a, 0x04, 0x07, 
  0x05, 0x0a, 0x02, 0x08, 0x17, 0x04, 0x0b, 0x0a, 0x33, 0x04, 0x0b, 0x01, 
  0x0a, 0x05, 0x06, 0x02, 0x07, 0x0a, 0x7c, 0x0c, 0x03, 0x0b, 0x19, 0x04, 
  0x09, 0x11, 0x01, 0x08, 0x03, 0x6b, 0x00, 0x09, 0x08, 0x1f, 0x06, 0x00, 
  0x06, 0x09, 0x0a, 0xdc, 0x0a, 0x0b, 0x01, 0x09, 0x02, 0x02, 0x10, 0x06, 
  0x0a, 0x0b, 0x3b, 0x01, 0x08, 0x01, 0x25, 0x09, 0x0c, 0x19, 0x04, 0x05, 
  0x02, 0x17, 0x01, 0x01, 0xb6, 0x09, 0x08, 0x02, 0x04, 0x05, 0x02, 0x00, 
  0x03, 0x03, 0x0a, 0x00, 0x07, 0x0b, 0x06, 0xf4, 0x06, 0x00, 0x0a, 0x02, 
  0x04, 0x02, 0x02, 0x18, 0x01, 0x0b, 0x0a, 0x1d, 0x03, 0x0c, 0x9d, 0x07, 
  0x02, 0x06, 0x0c, 0x07, 0x0a, 0x0b, 0x12, 0x0c, 0x0c, 0x08, 0x1b, 0x02, 
  0x01, 0x90, 0x0c, 0x08, 0x0c, 0x0c, 0x20, 0x0b, 0x02, 0x0b, 0x0b, 0x00, 
  0x04, 0x66, 0x07, 0x01, 0x09, 0x09, 0x0a, 0x0b, 0x02, 0x02, 0x0a, 0x19, 
  0x0c, 0x0c, 0x06, 0x14, 0x07, 0x04, 0x01, 0x04, 0x01, 0x66, 0x0a, 0x04, 
  0x06, 0x13, 0x05, 0x08, 0x0f, 0x07, 0x08, 0x09, 0x03, 0x00, 0x04, 0xc3, 
  0x03, 0x0b, 0x08, 0x07, 0x1c, 0x0a, 0x08, 0x21, 0x06, 0x09, 0x07, 0x07, 
  0x03, 0x0b, 0x23, 0x08, 0x0c, 0x01, 0x06, 0x22, 0x00, 0x03, 0x05, 0x07, 
  0x0b, 0x4c, 0x01, 0x02, 0x05, 0x0f, 0x08, 0x0b, 0x1e, 0x02, 0x06, 0x0b, 
  0x1a, 0x01, 0x05, 0xa2, 0x08, 0x09, 0x07, 0x07, 0x16, 0x0c, 0x06, 0x1b, 
  0x0b, 0x09, 0x01, 0x1a, 0x0a, 0x0c, 0x0f, 0x09, 0x03, 0x09, 0x05, 0x0f, 
  0x07, 0x04, 0x05, 0x09, 0x02, 0x8c, 0x0b, 0x07, 0x04, 0x08, 0x01, 0x08, 
  0x1b, 0x0c, 0x07, 0x01, 0x0b, 0x03, 0x06, 0xcf, 0x02, 0x07, 0x08, 0x01, 
  0x20, 0x01, 0x07, 0x21, 0x09, 0x09, 0x06, 0x0a, 0x01, 0x04, 0x39, 0x07, 
  0x02, 0x0b, 0x04, 0x06, 0x03, 0x0a, 0x08, 0x09, 0x09, 0x08, 0x10, 0x05, 
  0x0a, 0x81, 0x05, 0x0c, 0x09, 0x00, 0x0c, 0x00, 0x02, 0x04, 0x0b, 0x0a, 
  0x17, 0x01, 0x06, 0x03, 0x18, 0x02, 0x0b, 0x02, 0x09, 0x05, 0xcc, 0x0b, 
  0x00, 0x02, 0x16, 0x0a, 0x00, 0x17, 0x00, 0x01, 0x01, 0xf6, 0x05, 0x05, 
  0x03, 0x1a, 0x05, 0x0b, 0x07, 0x0b, 0x09, 0x09, 0x08, 0x03, 0x03, 0x24, 
  0x03, 0x04, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 
  0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 
  0x06, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 
  0x09, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 
  0x0c, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0xef, 0xbe, 0x37, 0x13, 
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
  
};

static void init_memories(w2c_challenge* instance) {
  wasm_rt_allocate_memory(&instance->w2c_memory, 258, 258, 0);
  LOAD_DATA(instance->w2c_memory, 65536u, data_segment_data_w2c_challenge_d0, 456);
}

static void init_data_instances(w2c_challenge *instance) {
}

static const wasm_elem_segment_expr_t elem_segment_exprs_w2c_challenge_e0[] = {
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f4, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f5, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f6, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f7, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f8, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f9, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f10, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f11, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f12, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f13, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f14, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f15, {NULL}, 0},
  {RefFunc, w2c_challenge_t0, (wasm_rt_function_ptr_t)w2c_challenge_f16, {NULL}, 0},
};

static void init_tables(w2c_challenge* instance) {
  wasm_rt_allocate_funcref_table(&instance->w2c_0x5F_indirect_function_table, 14, 14);
  funcref_table_init(&instance->w2c_0x5F_indirect_function_table, elem_segment_exprs_w2c_challenge_e0, 13, 1u, 0, 13, instance);
}

static void init_elem_instances(w2c_challenge *instance) {
}

/* export: 'memory' */
wasm_rt_memory_t* w2c_challenge_memory(w2c_challenge* instance) {
  return &instance->w2c_memory;
}

/* export: '__wasm_call_ctors' */
void w2c_challenge_0x5F_wasm_call_ctors(w2c_challenge* instance) {
  w2c_challenge_0x5F_wasm_call_ctors_0(instance);
}

/* export: 'check_flag' */
u32 w2c_challenge_check_flag(w2c_challenge* instance, u32 var_p0) {
  return w2c_challenge_check_flag_0(instance, var_p0);
}

/* export: '__indirect_function_table' */
wasm_rt_funcref_table_t* w2c_challenge_0x5F_indirect_function_table(w2c_challenge* instance) {
  return &instance->w2c_0x5F_indirect_function_table;
}

/* export: 'fflush' */
u32 w2c_challenge_fflush(w2c_challenge* instance, u32 var_p0) {
  return w2c_challenge_fflush_0(instance, var_p0);
}

/* export: 'emscripten_stack_init' */
void w2c_challenge_emscripten_stack_init(w2c_challenge* instance) {
  w2c_challenge_emscripten_stack_init_0(instance);
}

/* export: 'emscripten_stack_get_free' */
u32 w2c_challenge_emscripten_stack_get_free(w2c_challenge* instance) {
  return w2c_challenge_emscripten_stack_get_free_0(instance);
}

/* export: 'emscripten_stack_get_base' */
u32 w2c_challenge_emscripten_stack_get_base(w2c_challenge* instance) {
  return w2c_challenge_emscripten_stack_get_base_0(instance);
}

/* export: 'emscripten_stack_get_end' */
u32 w2c_challenge_emscripten_stack_get_end(w2c_challenge* instance) {
  return w2c_challenge_emscripten_stack_get_end_0(instance);
}

/* export: '_emscripten_stack_restore' */
void w2c_challenge_0x5Femscripten_stack_restore(w2c_challenge* instance, u32 var_p0) {
  w2c_challenge_0x5Femscripten_stack_restore_0(instance, var_p0);
}

/* export: '_emscripten_stack_alloc' */
u32 w2c_challenge_0x5Femscripten_stack_alloc(w2c_challenge* instance, u32 var_p0) {
  return w2c_challenge_0x5Femscripten_stack_alloc_0(instance, var_p0);
}

/* export: 'emscripten_stack_get_current' */
u32 w2c_challenge_emscripten_stack_get_current(w2c_challenge* instance) {
  return w2c_challenge_emscripten_stack_get_current_0(instance);
}

void wasm2c_challenge_instantiate(w2c_challenge* instance) {
  assert(wasm_rt_is_initialized());
  init_globals(instance);
  init_tables(instance);
  init_memories(instance);
  init_elem_instances(instance);
  init_data_instances(instance);
}

void wasm2c_challenge_free(w2c_challenge* instance) {
  wasm_rt_free_funcref_table(&instance->w2c_0x5F_indirect_function_table);
  wasm_rt_free_memory(&instance->w2c_memory);
}

wasm_rt_func_type_t wasm2c_challenge_get_func_type(uint32_t param_count, uint32_t result_count, ...) {
  va_list args;
  
  if (param_count == 0 && result_count == 0) {
    va_start(args, result_count);
    if (true) {
      va_end(args);
      return w2c_challenge_t0;
    }
    va_end(args);
  }
  
  if (param_count == 3 && result_count == 1) {
    va_start(args, result_count);
    if (true && va_arg(args, wasm_rt_type_t) == WASM_RT_I32 && va_arg(args, wasm_rt_type_t) == WASM_RT_I32 && va_arg(args, wasm_rt_type_t) == WASM_RT_I32 && va_arg(args, wasm_rt_type_t) == WASM_RT_I32) {
      va_end(args);
      return w2c_challenge_t1;
    }
    va_end(args);
  }
  
  if (param_count == 3 && result_count == 1) {
    va_start(args, result_count);
    if (true && va_arg(args, wasm_rt_type_t) == WASM_RT_I32 && va_arg(args, wasm_rt_type_t) == WASM_RT_I64 && va_arg(args, wasm_rt_type_t) == WASM_RT_I32 && va_arg(args, wasm_rt_type_t) == WASM_RT_I64) {
      va_end(args);
      return w2c_challenge_t2;
    }
    va_end(args);
  }
  
  if (param_count == 1 && result_count == 0) {
    va_start(args, result_count);
    if (true && va_arg(args, wasm_rt_type_t) == WASM_RT_I32) {
      va_end(args);
      return w2c_challenge_t3;
    }
    va_end(args);
  }
  
  if (param_count == 0 && result_count == 1) {
    va_start(args, result_count);
    if (true && va_arg(args, wasm_rt_type_t) == WASM_RT_I32) {
      va_end(args);
      return w2c_challenge_t4;
    }
    va_end(args);
  }
  
  if (param_count == 1 && result_count == 1) {
    va_start(args, result_count);
    if (true && va_arg(args, wasm_rt_type_t) == WASM_RT_I32 && va_arg(args, wasm_rt_type_t) == WASM_RT_I32) {
      va_end(args);
      return w2c_challenge_t5;
    }
    va_end(args);
  }
  
  return NULL;
}

void w2c_challenge_0x5F_wasm_call_ctors_0(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  w2c_challenge_emscripten_stack_init_0(instance);
  FUNC_EPILOGUE;
}

void w2c_challenge_f1(w2c_challenge* instance, u32 var_p0) {
  u32 var_l1 = 0, var_l2 = 0, var_l3 = 0, var_l4 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l1 = var_i0;
  var_i0 = var_l1;
  var_i1 = var_p0;
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66056u);
  var_i1 = 256u;
  var_i0 = var_i0 < var_i1;
  var_i1 = 1u;
  var_i0 &= var_i1;
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B0;}
  var_i0 = var_l1;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 15u);
  var_l2 = var_i0;
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66056u);
  var_l3 = var_i0;
  var_i0 = var_l3;
  var_i1 = 1u;
  var_i0 += var_i1;
  var_l4 = var_i0;
  var_i0 = 0u;
  var_i1 = var_l4;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 66056, var_i1);
  var_i0 = var_l3;
  var_i1 = var_l2;
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 66080, var_i1);
  var_B0:;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

u32 w2c_challenge_f2(w2c_challenge* instance) {
  u32 var_l0 = 0, var_l1 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1;
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66056u);
  var_i1 = 0u;
  var_i0 = var_i0 > var_i1;
  var_i1 = 1u;
  var_i0 &= var_i1;
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B1;}
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66056u);
  var_i1 = 4294967295u;
  var_i0 += var_i1;
  var_l0 = var_i0;
  var_i0 = 0u;
  var_i1 = var_l0;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 66056, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 66080u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_l1 = var_i0;
  goto var_B0;
  var_B1:;
  var_i0 = 0u;
  var_l1 = var_i0;
  var_B0:;
  var_i0 = var_l1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
  return var_i0;
}

void w2c_challenge_f3(w2c_challenge* instance) {
  u32 var_l0 = 0, var_l1 = 0, var_l2 = 0, var_l3 = 0, var_l4 = 0, var_l5 = 0, var_l6 = 0, var_l7 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2, var_i3;
  u64 var_j0, var_j1;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  var_i1 = 12u;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 12, var_i1);
  var_L1: 
    var_i0 = var_l0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 12u);
    var_i1 = 0u;
    var_i0 = (u32)((s32)var_i0 > (s32)var_i1);
    var_i1 = 1u;
    var_i0 &= var_i1;
    var_i0 = !(var_i0);
    if (var_i0) {goto var_B0;}
    var_i0 = 0u;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66052u);
    var_j0 = (u64)(var_i0);
    var_j1 = 1103515245ull;
    var_j0 *= var_j1;
    var_j1 = 12345ull;
    var_j0 += var_j1;
    var_j1 = 2147483647ull;
    var_j0 &= var_j1;
    var_i0 = (u32)(var_j0);
    var_l1 = var_i0;
    var_i0 = 0u;
    var_i1 = var_l1;
    i32_store(&instance->w2c_memory, (u64)(var_i0) + 66052, var_i1);
    var_i0 = var_l0;
    var_i1 = 0u;
    var_i1 = i32_load(&instance->w2c_memory, (u64)(var_i1) + 66052u);
    var_i2 = var_l0;
    var_i2 = i32_load(&instance->w2c_memory, (u64)(var_i2) + 12u);
    var_i3 = 1u;
    var_i2 += var_i3;
    var_i1 = REM_U(var_i1, var_i2);
    i32_store(&instance->w2c_memory, (u64)(var_i0) + 8, var_i1);
    var_i0 = var_l0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 12u);
    var_l2 = var_i0;
    var_i0 = var_l0;
    var_i1 = 66000u;
    var_i2 = var_l2;
    var_i3 = 2u;
    var_i2 <<= (var_i3 & 31);
    var_i1 += var_i2;
    var_i1 = i32_load(&instance->w2c_memory, (u64)(var_i1));
    i32_store(&instance->w2c_memory, (u64)(var_i0) + 4, var_i1);
    var_i0 = var_l0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 8u);
    var_l3 = var_i0;
    var_i0 = 66000u;
    var_i1 = var_l3;
    var_i2 = 2u;
    var_i1 <<= (var_i2 & 31);
    var_i0 += var_i1;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0));
    var_l4 = var_i0;
    var_i0 = var_l0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 12u);
    var_l5 = var_i0;
    var_i0 = 66000u;
    var_i1 = var_l5;
    var_i2 = 2u;
    var_i1 <<= (var_i2 & 31);
    var_i0 += var_i1;
    var_i1 = var_l4;
    i32_store(&instance->w2c_memory, (u64)(var_i0), var_i1);
    var_i0 = var_l0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 4u);
    var_l6 = var_i0;
    var_i0 = var_l0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 8u);
    var_l7 = var_i0;
    var_i0 = 66000u;
    var_i1 = var_l7;
    var_i2 = 2u;
    var_i1 <<= (var_i2 & 31);
    var_i0 += var_i1;
    var_i1 = var_l6;
    i32_store(&instance->w2c_memory, (u64)(var_i0), var_i1);
    var_i0 = var_l0;
    var_i1 = var_l0;
    var_i1 = i32_load(&instance->w2c_memory, (u64)(var_i1) + 12u);
    var_i2 = 4294967295u;
    var_i1 += var_i2;
    i32_store(&instance->w2c_memory, (u64)(var_i0) + 12, var_i1);
    goto var_L1;
  var_B0:;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f4(w2c_challenge* instance) {
  u32 var_l0 = 0, var_l1 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1;
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66060u);
  var_l0 = var_i0;
  var_i0 = var_l0;
  var_i1 = 1u;
  var_i0 += var_i1;
  var_l1 = var_i0;
  var_i0 = 0u;
  var_i1 = var_l1;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 66060, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 65536u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f5(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66064u);
  var_i1 = w2c_challenge_f2(instance);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 += var_i1;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0));
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f6(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 += var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f7(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 -= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f8(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 ^= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f9(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 |= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f10(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f11(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i2 = 7u;
  var_i1 &= var_i2;
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 <<= (var_i1 & 31);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f12(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i2 = 7u;
  var_i1 &= var_i2;
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 = (u32)((s32)var_i0 >> (var_i1 & 31));
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f13(w2c_challenge* instance) {
  u32 var_l0 = 0, var_l1 = 0, var_l2 = 0, var_l3 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2, var_i3;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i2 = 7u;
  var_i1 &= var_i2;
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 <<= (var_i1 & 31);
  var_l1 = var_i0;
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_l2 = var_i0;
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 15u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_l3 = var_i0;
  var_i0 = var_l1;
  var_i1 = var_l2;
  var_i2 = 8u;
  var_i3 = var_l3;
  var_i2 -= var_i3;
  var_i1 = (u32)((s32)var_i1 >> (var_i2 & 31));
  var_i0 |= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f14(w2c_challenge* instance) {
  u32 var_l0 = 0, var_l1 = 0, var_l2 = 0, var_l3 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2, var_i3;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i2 = 7u;
  var_i1 &= var_i2;
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i0 = (u32)((s32)var_i0 >> (var_i1 & 31));
  var_l1 = var_i0;
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_l2 = var_i0;
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 15u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_l3 = var_i0;
  var_i0 = var_l1;
  var_i1 = var_l2;
  var_i2 = 8u;
  var_i3 = var_l3;
  var_i2 -= var_i3;
  var_i1 <<= (var_i2 & 31);
  var_i0 |= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f15(w2c_challenge* instance) {
  u32 var_l0 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  var_i2 = 1u;
  var_i1 |= var_i2;
  var_i0 = I32_REM_S(var_i0, var_i1);
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

void w2c_challenge_f16(w2c_challenge* instance) {
  u32 var_l0 = 0, var_l1 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2, var_i3;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l0 = var_i0;
  var_i0 = var_l0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 15, var_i1);
  var_i0 = var_l0;
  var_i1 = w2c_challenge_f2(instance);
  i32_store8(&instance->w2c_memory, (u64)(var_i0) + 14, var_i1);
  var_i0 = var_l0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0) + 14u);
  var_i1 = 255u;
  var_i0 &= var_i1;
  var_i1 = var_l0;
  var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 15u);
  var_i2 = 255u;
  var_i1 &= var_i2;
  printf("DEBUG: Calc = %d | Target = %d\n", var_i0, var_i1);
  var_i0 = var_i0 == var_i1;
  var_l1 = var_i0;
  var_i0 = 1u;
  var_i1 = 0u;
  var_i2 = var_l1;
  var_i3 = 1u;
  var_i2 &= var_i3;
  var_i0 = var_i2 ? var_i0 : var_i1;
  var_i1 = 255u;
  var_i0 &= var_i1;
  w2c_challenge_f1(instance, var_i0);
  var_i0 = var_l0;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
}

u32 w2c_challenge_check_flag_0(w2c_challenge* instance, u32 var_p0) {
  u32 var_l1 = 0, var_l2 = 0, var_l3 = 0, var_l4 = 0, var_l5 = 0, var_l6 = 0, var_l7 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2;
  var_i0 = instance->w2c_g0;
  var_i1 = 16u;
  var_i0 -= var_i1;
  var_l1 = var_i0;
  var_i0 = var_l1;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l1;
  var_i1 = var_p0;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 8, var_i1);
  var_i0 = var_l1;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 8u);
  var_i0 = w2c_challenge_f18(instance, var_i0);
  var_i1 = 38u;
  var_i0 = var_i0 != var_i1;
  var_i1 = 1u;
  var_i0 &= var_i1;
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B1;}
  var_i0 = var_l1;
  var_i1 = 0u;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 12, var_i1);
  goto var_B0;
  var_B1:;
  var_i0 = 65924u;
  var_l2 = var_i0;
  var_i0 = 66000u;
  var_i1 = var_l2;
  var_i2 = 68u;
  memory_copy(&instance->w2c_memory, &instance->w2c_memory, var_i0, var_i1, var_i2);
  var_i0 = var_l1;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 8u);
  var_l3 = var_i0;
  var_i0 = 0u;
  var_i1 = var_l3;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 66064, var_i1);
  var_L3: 
    var_i0 = 0u;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66060u);
    var_i1 = 387u;
    var_i0 = var_i0 < var_i1;
    var_i1 = 1u;
    var_i0 &= var_i1;
    var_i0 = !(var_i0);
    if (var_i0) {goto var_B2;}
    var_i0 = 0u;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66060u);
    var_l4 = var_i0;
    var_i0 = var_l4;
    var_i1 = 1u;
    var_i0 += var_i1;
    var_l5 = var_i0;
    var_i0 = 0u;
    var_i1 = var_l5;
    i32_store(&instance->w2c_memory, (u64)(var_i0) + 66060, var_i1);
    var_i0 = var_l1;
    var_i1 = var_l4;
    var_i1 = i32_load8_u(&instance->w2c_memory, (u64)(var_i1) + 65536u);
    var_i2 = 255u;
    var_i1 &= var_i2;
    var_i2 = 13u;
    var_i1 = I32_REM_S(var_i1, var_i2);
    i32_store(&instance->w2c_memory, (u64)(var_i0) + 4, var_i1);
    var_i0 = var_l1;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 4u);
    var_l6 = var_i0;
    var_i0 = 66000u;
    var_i1 = var_l6;
    var_i2 = 2u;
    var_i1 <<= (var_i2 & 31);
    var_i0 += var_i1;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0));
    CALL_INDIRECT(instance->w2c_0x5F_indirect_function_table, void (*)(void*), w2c_challenge_t0, var_i0, instance->w2c_0x5F_indirect_function_table.data[var_i0].module_instance);
    w2c_challenge_f3(instance);
    goto var_L3;
  var_B2:;
  var_i0 = var_l1;
  var_i1 = w2c_challenge_f2(instance);
  var_i2 = 255u;
  var_i1 &= var_i2;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 12, var_i1);
  var_B0:;
  var_i0 = var_l1;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 12u);
  var_l7 = var_i0;
  var_i0 = var_l1;
  var_i1 = 16u;
  var_i0 += var_i1;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l7;
  goto var_Bfunc;
  var_Bfunc:;
  FUNC_EPILOGUE;
  return var_i0;
}

u32 w2c_challenge_f18(w2c_challenge* instance, u32 var_p0) {
  u32 var_l1 = 0, var_l2 = 0, var_l3 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1;
  var_i0 = var_p0;
  var_l1 = var_i0;
  var_i0 = var_p0;
  var_i1 = 3u;
  var_i0 &= var_i1;
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B1;}
  var_i0 = var_p0;
  var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0));
  if (var_i0) {goto var_B2;}
  var_i0 = var_p0;
  var_i1 = var_p0;
  var_i0 -= var_i1;
  goto var_Bfunc;
  var_B2:;
  var_i0 = var_p0;
  var_l1 = var_i0;
  var_L3: 
    var_i0 = var_l1;
    var_i1 = 1u;
    var_i0 += var_i1;
    var_l1 = var_i0;
    var_i1 = 3u;
    var_i0 &= var_i1;
    var_i0 = !(var_i0);
    if (var_i0) {goto var_B1;}
    var_i0 = var_l1;
    var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0));
    if (var_i0) {goto var_L3;}
    goto var_B0;
  var_B1:;
  var_L4: 
    var_i0 = var_l1;
    var_l2 = var_i0;
    var_i1 = 4u;
    var_i0 += var_i1;
    var_l1 = var_i0;
    var_i0 = 16843008u;
    var_i1 = var_l2;
    var_i1 = i32_load(&instance->w2c_memory, (u64)(var_i1));
    var_l3 = var_i1;
    var_i0 -= var_i1;
    var_i1 = var_l3;
    var_i0 |= var_i1;
    var_i1 = 2155905152u;
    var_i0 &= var_i1;
    var_i1 = 2155905152u;
    var_i0 = var_i0 == var_i1;
    if (var_i0) {goto var_L4;}
  var_L5: 
    var_i0 = var_l2;
    var_l1 = var_i0;
    var_i1 = 1u;
    var_i0 += var_i1;
    var_l2 = var_i0;
    var_i0 = var_l1;
    var_i0 = i32_load8_u(&instance->w2c_memory, (u64)(var_i0));
    if (var_i0) {goto var_L5;}
  var_B0:;
  var_i0 = var_l1;
  var_i1 = var_p0;
  var_i0 -= var_i1;
  var_Bfunc:;
  FUNC_EPILOGUE;
  return var_i0;
}

void w2c_challenge_f19(w2c_challenge* instance, u32 var_p0) {
  FUNC_PROLOGUE;
  FUNC_EPILOGUE;
}

void w2c_challenge_f20(w2c_challenge* instance, u32 var_p0) {
  FUNC_PROLOGUE;
  FUNC_EPILOGUE;
}

u32 w2c_challenge_f21(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0;
  var_i0 = 66336u;
  w2c_challenge_f19(instance, var_i0);
  var_i0 = 66340u;
  FUNC_EPILOGUE;
  return var_i0;
}

void w2c_challenge_f22(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0;
  var_i0 = 66336u;
  w2c_challenge_f20(instance, var_i0);
  FUNC_EPILOGUE;
}

u32 w2c_challenge_f23(w2c_challenge* instance, u32 var_p0) {
  FUNC_PROLOGUE;
  u32 var_i0;
  var_i0 = 1u;
  FUNC_EPILOGUE;
  return var_i0;
}

void w2c_challenge_f24(w2c_challenge* instance, u32 var_p0) {
  FUNC_PROLOGUE;
  FUNC_EPILOGUE;
}

u32 w2c_challenge_fflush_0(w2c_challenge* instance, u32 var_p0) {
  u32 var_l1 = 0, var_l2 = 0, var_l3 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1, var_i2, var_i3;
  u64 var_j0, var_j1;
  var_i0 = var_p0;
  if (var_i0) {goto var_B0;}
  var_i0 = 0u;
  var_l1 = var_i0;
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66344u);
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B1;}
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66344u);
  var_i0 = w2c_challenge_fflush_0(instance, var_i0);
  var_l1 = var_i0;
  var_B1:;
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66344u);
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B2;}
  var_i0 = 0u;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 66344u);
  var_i0 = w2c_challenge_fflush_0(instance, var_i0);
  var_i1 = var_l1;
  var_i0 |= var_i1;
  var_l1 = var_i0;
  var_B2:;
  var_i0 = w2c_challenge_f21(instance);
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0));
  var_p0 = var_i0;
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B3;}
  var_L4: 
    var_i0 = var_p0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 76u);
    var_i1 = 0u;
    var_i0 = (u32)((s32)var_i0 >= (s32)var_i1);
    if (var_i0) {goto var_B6;}
    var_i0 = 1u;
    var_l2 = var_i0;
    goto var_B5;
    var_B6:;
    var_i0 = var_p0;
    var_i0 = w2c_challenge_f23(instance, var_i0);
    var_i0 = !(var_i0);
    var_l2 = var_i0;
    var_B5:;
    var_i0 = var_p0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 20u);
    var_i1 = var_p0;
    var_i1 = i32_load(&instance->w2c_memory, (u64)(var_i1) + 28u);
    var_i0 = var_i0 == var_i1;
    if (var_i0) {goto var_B7;}
    var_i0 = var_p0;
    var_i0 = w2c_challenge_fflush_0(instance, var_i0);
    var_i1 = var_l1;
    var_i0 |= var_i1;
    var_l1 = var_i0;
    var_B7:;
    var_i0 = var_l2;
    if (var_i0) {goto var_B8;}
    var_i0 = var_p0;
    w2c_challenge_f24(instance, var_i0);
    var_B8:;
    var_i0 = var_p0;
    var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 56u);
    var_p0 = var_i0;
    if (var_i0) {goto var_L4;}
  var_B3:;
  w2c_challenge_f22(instance);
  var_i0 = var_l1;
  goto var_Bfunc;
  var_B0:;
  var_i0 = var_p0;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 76u);
  var_i1 = 0u;
  var_i0 = (u32)((s32)var_i0 >= (s32)var_i1);
  if (var_i0) {goto var_B10;}
  var_i0 = 1u;
  var_l2 = var_i0;
  goto var_B9;
  var_B10:;
  var_i0 = var_p0;
  var_i0 = w2c_challenge_f23(instance, var_i0);
  var_i0 = !(var_i0);
  var_l2 = var_i0;
  var_B9:;
  var_i0 = var_p0;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 20u);
  var_i1 = var_p0;
  var_i1 = i32_load(&instance->w2c_memory, (u64)(var_i1) + 28u);
  var_i0 = var_i0 == var_i1;
  if (var_i0) {goto var_B13;}
  var_i0 = var_p0;
  var_i1 = 0u;
  var_i2 = 0u;
  var_i3 = var_p0;
  var_i3 = i32_load(&instance->w2c_memory, (u64)(var_i3) + 36u);
  var_i0 = CALL_INDIRECT(instance->w2c_0x5F_indirect_function_table, u32 (*)(void*, u32, u32, u32), w2c_challenge_t1, var_i3, instance->w2c_0x5F_indirect_function_table.data[var_i3].module_instance, var_i0, var_i1, var_i2);
  var_i0 = var_p0;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 20u);
  if (var_i0) {goto var_B13;}
  var_i0 = 4294967295u;
  var_l1 = var_i0;
  var_i0 = var_l2;
  var_i0 = !(var_i0);
  if (var_i0) {goto var_B12;}
  goto var_B11;
  var_B13:;
  var_i0 = var_p0;
  var_i0 = i32_load(&instance->w2c_memory, (u64)(var_i0) + 4u);
  var_l1 = var_i0;
  var_i1 = var_p0;
  var_i1 = i32_load(&instance->w2c_memory, (u64)(var_i1) + 8u);
  var_l3 = var_i1;
  var_i0 = var_i0 == var_i1;
  if (var_i0) {goto var_B14;}
  var_i0 = var_p0;
  var_i1 = var_l1;
  var_i2 = var_l3;
  var_i1 -= var_i2;
  var_j1 = (u64)(s64)(s32)(var_i1);
  var_i2 = 1u;
  var_i3 = var_p0;
  var_i3 = i32_load(&instance->w2c_memory, (u64)(var_i3) + 40u);
  var_j0 = CALL_INDIRECT(instance->w2c_0x5F_indirect_function_table, u64 (*)(void*, u32, u64, u32), w2c_challenge_t2, var_i3, instance->w2c_0x5F_indirect_function_table.data[var_i3].module_instance, var_i0, var_j1, var_i2);
  var_B14:;
  var_i0 = 0u;
  var_l1 = var_i0;
  var_i0 = var_p0;
  var_i1 = 0u;
  i32_store(&instance->w2c_memory, (u64)(var_i0) + 28, var_i1);
  var_i0 = var_p0;
  var_j1 = 0ull;
  i64_store(&instance->w2c_memory, (u64)(var_i0) + 16, var_j1);
  var_i0 = var_p0;
  var_j1 = 0ull;
  i64_store(&instance->w2c_memory, (u64)(var_i0) + 4, var_j1);
  var_i0 = var_l2;
  if (var_i0) {goto var_B11;}
  var_B12:;
  var_i0 = var_p0;
  w2c_challenge_f24(instance, var_i0);
  var_B11:;
  var_i0 = var_l1;
  var_Bfunc:;
  FUNC_EPILOGUE;
  return var_i0;
}

void w2c_challenge_emscripten_stack_init_0(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0, var_i1;
  var_i0 = 65536u;
  instance->w2c_g2 = var_i0;
  var_i0 = 0u;
  var_i1 = 15u;
  var_i0 += var_i1;
  var_i1 = 4294967280u;
  var_i0 &= var_i1;
  instance->w2c_g1 = var_i0;
  FUNC_EPILOGUE;
}

u32 w2c_challenge_emscripten_stack_get_free_0(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0, var_i1;
  var_i0 = instance->w2c_g0;
  var_i1 = instance->w2c_g1;
  var_i0 -= var_i1;
  FUNC_EPILOGUE;
  return var_i0;
}

u32 w2c_challenge_emscripten_stack_get_base_0(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0;
  var_i0 = instance->w2c_g2;
  FUNC_EPILOGUE;
  return var_i0;
}

u32 w2c_challenge_emscripten_stack_get_end_0(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0;
  var_i0 = instance->w2c_g1;
  FUNC_EPILOGUE;
  return var_i0;
}

void w2c_challenge_0x5Femscripten_stack_restore_0(w2c_challenge* instance, u32 var_p0) {
  FUNC_PROLOGUE;
  u32 var_i0;
  var_i0 = var_p0;
  instance->w2c_g0 = var_i0;
  FUNC_EPILOGUE;
}

u32 w2c_challenge_0x5Femscripten_stack_alloc_0(w2c_challenge* instance, u32 var_p0) {
  u32 var_l1 = 0, var_l2 = 0;
  FUNC_PROLOGUE;
  u32 var_i0, var_i1;
  var_i0 = instance->w2c_g0;
  var_i1 = var_p0;
  var_i0 -= var_i1;
  var_i1 = 4294967280u;
  var_i0 &= var_i1;
  var_l1 = var_i0;
  instance->w2c_g0 = var_i0;
  var_i0 = var_l1;
  FUNC_EPILOGUE;
  return var_i0;
}

u32 w2c_challenge_emscripten_stack_get_current_0(w2c_challenge* instance) {
  FUNC_PROLOGUE;
  u32 var_i0;
  var_i0 = instance->w2c_g0;
  FUNC_EPILOGUE;
  return var_i0;
}
