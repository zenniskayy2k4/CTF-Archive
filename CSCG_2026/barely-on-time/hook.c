#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/mman.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

static int dump_count = 0;

int mprotect(void *addr, size_t len, int prot) {
    int (*orig_mprotect)(void *, size_t, int) = dlsym(RTLD_NEXT, "mprotect");

    if (prot == (PROT_READ | PROT_EXEC)) {
        char filename[256];
        snprintf(filename, sizeof(filename), "jit_dump_%d.bin", dump_count++);
        int fd = open(filename, O_WRONLY | O_CREAT | O_TRUNC, 0666);
        if (fd >= 0) {
            write(fd, addr, len);
            close(fd);
            printf("[+] Dumped JIT code to %s (len: %zu)\n", filename, len);
        }
    }
    
    return orig_mprotect(addr, len, prot);
}