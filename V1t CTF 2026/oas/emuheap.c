// emuheap.c
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

extern void *__libc_malloc(size_t size);
extern void __libc_free(void *ptr);
extern void *__libc_realloc(void *ptr, size_t size);

#define MALLOC_HOOK_ADDR ((void**)0x6187a0)
#define FREE_HOOK_ADDR   ((void**)0x6187a8)

#define FAKE_LO 0x6159a0ULL
#define FAKE_HI 0x618800ULL

static void *fastbin = NULL;
static int in_malloc = 0;
static int in_free = 0;

static int is_fake(void *p) {
    uintptr_t x = (uintptr_t)p;
    return x >= FAKE_LO && x < FAKE_HI;
}

static size_t chunk_size(void *p) {
    if (!p || is_fake(p)) return 0x30;
    return ((size_t *)p)[-1] & ~(size_t)0xf;
}

static int is_0x30_chunk(void *p) {
    return is_fake(p) || chunk_size(p) == 0x30;
}

void *malloc(size_t size) {
    int reent = in_malloc;
    void *hook = *MALLOC_HOOK_ADDR;

    if (hook && !reent) {
        in_malloc = 1;
        void *(*fn)(size_t) = hook;
        void *r = fn(size);
        in_malloc = 0;
        return r;
    }

    if (((size + 0xf) & ~0xfULL) == 0x20 && fastbin) {
        void *r = fastbin;
        fastbin = *(void **)r;
        return r;
    }

    return __libc_malloc(size);
}

void free(void *ptr) {
    if (!ptr) return;

    if (!in_free) {
        void *hook = *FREE_HOOK_ADDR;
        if (hook) {
            in_free = 1;
            void (*fn)(void *) = hook;
            fn(ptr);
            in_free = 0;
            return;
        }
    }

    if (is_0x30_chunk(ptr)) {
        *(void **)ptr = fastbin;
        fastbin = ptr;
        return;
    }

    __libc_free(ptr);
}

void *realloc(void *ptr, size_t size) {
    if (ptr && is_fake(ptr)) {
        void *r = malloc(size);
        if (r) memcpy(r, ptr, size < 0x20 ? size : 0x20);
        return r;
    }
    return __libc_realloc(ptr, size);
}

void *calloc(size_t n, size_t s) {
    size_t z = n * s;
    void *r = malloc(z);
    if (r) memset(r, 0, z);
    return r;
}