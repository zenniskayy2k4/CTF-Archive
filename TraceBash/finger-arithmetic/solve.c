#define _GNU_SOURCE
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uintptr_t base_addr = 0;

typedef int (*cmp_func_t)(uint32_t, void *, unsigned int);
static cmp_func_t cmp_hand = NULL;

struct Target {
    const char *name;
    uintptr_t off;
    unsigned int size;
};

static struct Target targets[] = {
    {"T2", 0x237D0, 33093},
    {"T3", 0x2B920, 30908},
    {"T4", 0x331E0, 31531},
    {"T5", 0x3AD10, 28920},
    {"T6", 0x41E10, 29141},
    {"T7", 0x48FF0, 29332},
    {"T8", 0x50290, 33585},
    {"T9", 0x585D0, 30602},
};

static int cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;

    if (info->dlpi_name == NULL || info->dlpi_name[0] == '\0') {
        base_addr = (uintptr_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}

static uint32_t u32le(const unsigned char b[4]) {
    return ((uint32_t)b[0])
         | ((uint32_t)b[1] << 8)
         | ((uint32_t)b[2] << 16)
         | ((uint32_t)b[3] << 24);
}

static void p32le(uint32_t x, unsigned char out[4]) {
    out[0] = x & 0xff;
    out[1] = (x >> 8) & 0xff;
    out[2] = (x >> 16) & 0xff;
    out[3] = (x >> 24) & 0xff;
}

static int check_target(int tidx, uint32_t x) {
    void *png = (void *)(base_addr + targets[tidx].off);
    return cmp_hand(x, png, targets[tidx].size) != 0;
}

static uint64_t ipow(uint64_t a, int b) {
    uint64_t r = 1;
    while (b--) r *= a;
    return r;
}

static void make_block(
    uint64_t id,
    const char *charset,
    int clen,
    const unsigned char *prefix,
    int plen,
    const unsigned char *suffix,
    int slen,
    unsigned char out[4]
) {
    int mid = 4 - plen - slen;

    for (int i = 0; i < plen; i++) {
        out[i] = prefix[i];
    }

    for (int i = mid - 1; i >= 0; i--) {
        out[plen + i] = charset[id % clen];
        id /= clen;
    }

    for (int i = 0; i < slen; i++) {
        out[plen + mid + i] = suffix[i];
    }
}

static int brute_block(
    int tidx,
    uint32_t prevT,
    int op,
    const char *charset,
    const unsigned char *prefix,
    int plen,
    const unsigned char *suffix,
    int slen,
    unsigned char found_block[4],
    uint32_t *foundT
) {
    int clen = strlen(charset);
    int mid = 4 - plen - slen;
    uint64_t total = ipow(clen, mid);

    fprintf(stderr, "[*] brute %s, candidates=%llu\n",
            targets[tidx].name,
            (unsigned long long)total);

    for (uint64_t id = 0; id < total; id++) {
        unsigned char block[4];
        make_block(id, charset, clen, prefix, plen, suffix, slen, block);

        uint32_t wi = u32le(block);
        uint32_t T = 0;

        if (op == 0) {
            T = prevT ^ wi;
        } else if (op == 1) {
            T = wi - prevT;
        } else if (op == 2) {
            T = prevT + wi;
        }

        if (check_target(tidx, T)) {
            memcpy(found_block, block, 4);
            *foundT = T;

            fprintf(stderr, "[+] %s block = '%c%c%c%c', T = 0x%08x\n",
                    targets[tidx].name,
                    block[0], block[1], block[2], block[3],
                    T);
            return 1;
        }
    }

    return 0;
}

__attribute__((constructor))
static void solve(void) {
    dl_iterate_phdr(cb, NULL);

    if (!base_addr) {
        fprintf(stderr, "[-] cannot find base\n");
        _exit(1);
    }

    cmp_hand = (cmp_func_t)(base_addr + 0x15ee0);

    /*
       Charset nhỏ trước cho nhanh.
       Nếu fail thì đổi dòng này thành charset rộng hơn ở dưới.
    */
    const char *charset = "abcdefghijklmnopqrstuvwxyz0123456789_{}";

    /*
       Charset rộng hơn nếu cần:
       const char *charset =
           "abcdefghijklmnopqrstuvwxyz"
           "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
           "0123456789_{}-!@#$%^&*.,:; ";
    */

    uint32_t w[8];
    unsigned char flag[33];

    w[0] = u32le((const unsigned char *)"TBCT");

    uint32_t T = w[0] + 0x11223344;

    if (!check_target(0, T)) {
        fprintf(stderr, "[-] T2 failed\n");
        _exit(1);
    }

    fprintf(stderr, "[+] T2 ok: 0x%08x\n", T);

    unsigned char block[4];
    uint32_t newT;

    unsigned char p1[] = {'F', '{'};

    if (!brute_block(1, T, 0, charset, p1, 2, NULL, 0, block, &newT)) {
        fprintf(stderr, "[-] cannot find w1\n");
        _exit(1);
    }

    w[1] = u32le(block);
    T = newT;

    /*
       op:
       0 = xor      T = prevT ^ wi
       1 = sub      T = wi - prevT
       2 = add      T = prevT + wi
    */

    int ops[6] = {
        1, // T4 = w2 - T3
        0, // T5 = T4 ^ w3
        2, // T6 = T5 + w4
        0, // T7 = T6 ^ w5
        1, // T8 = w6 - T7
        0  // T9 = T8 ^ w7
    };

    for (int i = 0; i < 6; i++) {
        int idx = i + 2;
        int tidx = i + 2;

        unsigned char close_brace[] = {'}'};

        unsigned char *suffix = NULL;
        int slen = 0;

        if (idx == 7) {
            suffix = close_brace;
            slen = 1;
        }

        if (!brute_block(tidx, T, ops[i], charset, NULL, 0, suffix, slen, block, &newT)) {
            fprintf(stderr, "[-] cannot find w%d / %s\n", idx, targets[tidx].name);
            _exit(1);
        }

        w[idx] = u32le(block);
        T = newT;
    }

    for (int i = 0; i < 8; i++) {
        p32le(w[i], flag + 4 * i);
    }

    flag[32] = 0;

    printf("[+] FLAG: %s\n", flag);
    fflush(stdout);

    _exit(0);
}