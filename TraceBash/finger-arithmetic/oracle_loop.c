#define _GNU_SOURCE
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

static uintptr_t base_addr = 0;

static int cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;

    if (info->dlpi_name == NULL || info->dlpi_name[0] == '\0') {
        base_addr = (uintptr_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}

__attribute__((constructor))
static void run_oracle(void) {
    char *off_s = getenv("TARGET_OFF");
    char *size_s = getenv("TARGET_SIZE");

    if (!off_s || !size_s) {
        return;
    }

    dl_iterate_phdr(cb, NULL);

    if (!base_addr) {
        _exit(111);
    }

    uintptr_t func_addr = base_addr + 0x15ee0;
    uintptr_t target_addr = base_addr + strtoul(off_s, NULL, 0);
    unsigned int target_size = (unsigned int)strtoul(size_s, NULL, 0);

    int (*compare_hand_png_i32)(uint32_t, void *, unsigned int);
    compare_hand_png_i32 = (int (*)(uint32_t, void *, unsigned int))func_addr;

    uint32_t x;
    unsigned char out;

    while (read(0, &x, 4) == 4) {
        int ok = compare_hand_png_i32(x, (void *)target_addr, target_size);
        out = ok ? 1 : 0;
        write(1, &out, 1);
    }

    _exit(0);
}