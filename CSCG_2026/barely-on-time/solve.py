#!/usr/bin/env python3
import os
import sys
import json
import tempfile
import subprocess
from pathlib import Path

# Challenge-specific offsets.
# 0x25c7: right after the first 64-byte internal vector is computed.
BREAK_OFF = 0x25C7

N_INPUT = 63
N_BITS = N_INPUT * 8
N_OUT = 64


C_HELPER_TEMPLATE = r'''
#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>

static const char *exe_path = EXE_PATH_LITERAL;
static const unsigned long break_off = BREAK_OFF_LITERAL;

static unsigned long get_base(pid_t pid) {
    char path[128];
    char line[1024];

    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) {
        perror("fopen maps");
        exit(1);
    }

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, exe_path) && strstr(line, "r-xp")) {
            unsigned long start, end, off;
            if (sscanf(line, "%lx-%lx %*s %lx", &start, &end, &off) == 3) {
                fclose(f);
                return start - off;
            }
        }
    }

    fclose(f);
    fprintf(stderr, "[-] Could not find PIE base for %s in /proc/%d/maps\n", exe_path, pid);
    exit(1);
}

static long peek_qword(pid_t pid, unsigned long addr) {
    errno = 0;
    long v = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, 0);
    if (errno) {
        perror("PTRACE_PEEKDATA");
        exit(1);
    }
    return v;
}

static void poke_qword(pid_t pid, unsigned long addr, long val) {
    if (ptrace(PTRACE_POKETEXT, pid, (void *)addr, (void *)val) != 0) {
        perror("PTRACE_POKETEXT");
        exit(1);
    }
}

int main(int argc, char **argv) {
    char *inp = argc > 1 ? argv[1] : "";

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execl(exe_path, exe_path, inp, NULL);
        perror("execl");
        _exit(1);
    }

    int st;
    waitpid(pid, &st, 0);

    unsigned long base = get_base(pid);
    unsigned long bp = base + break_off;

    long orig = peek_qword(pid, bp);
    long patched = (orig & ~0xffL) | 0xcc;
    poke_qword(pid, bp, patched);

    while (1) {
        if (ptrace(PTRACE_CONT, pid, 0, 0) != 0) {
            perror("PTRACE_CONT");
            kill(pid, SIGKILL);
            return 1;
        }

        waitpid(pid, &st, 0);

        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            fprintf(stderr, "[-] Child exited before breakpoint\n");
            return 1;
        }

        struct user_regs_struct regs;
        if (ptrace(PTRACE_GETREGS, pid, 0, &regs) != 0) {
            perror("PTRACE_GETREGS");
            kill(pid, SIGKILL);
            return 1;
        }

        if (regs.rip == bp + 1) {
            /*
              At this point RAX is the object returned by the JIT/vector constructor.
              [RAX + 0x10] is the qword array of 64 internal bytes.
            */
            unsigned long obj = regs.rax;
            unsigned long arr = (unsigned long)peek_qword(pid, obj + 0x10);

            for (int i = 0; i < 64; i++) {
                if (i) putchar(' ');
                printf("%ld", peek_qword(pid, arr + 8UL * i));
            }
            putchar('\n');
            fflush(stdout);

            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
            return 0;
        }
    }

    return 0;
}
'''


def build_helper(binary: str, workdir: str) -> str:
    helper_c = os.path.join(workdir, "ptrace_vec.c")
    helper_bin = os.path.join(workdir, "ptrace_vec")

    c_src = C_HELPER_TEMPLATE
    c_src = c_src.replace("EXE_PATH_LITERAL", json.dumps(binary))
    c_src = c_src.replace("BREAK_OFF_LITERAL", hex(BREAK_OFF))

    with open(helper_c, "w", encoding="utf-8") as f:
        f.write(c_src)

    subprocess.check_call([
        "gcc",
        "-O2",
        "-Wall",
        helper_c,
        "-o",
        helper_bin,
    ])

    return helper_bin


def query(helper: str, bs: bytes) -> bytes:
    """
    Run helper with a byte-string argv.
    Important: argv cannot contain NUL bytes. The collection logic avoids NULs.
    """
    if b"\x00" in bs:
        raise ValueError("query input contains NUL byte; argv cannot carry it")

    p = subprocess.run(
        [helper, bs],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
    )

    if p.returncode != 0:
        raise RuntimeError(
            f"helper failed rc={p.returncode}\n"
            f"stdout={p.stdout!r}\n"
            f"stderr={p.stderr.decode(errors='replace')}"
        )

    parts = p.stdout.split()
    if len(parts) != N_OUT:
        raise RuntimeError(f"bad oracle output: got {len(parts)} parts: {p.stdout!r}")

    return bytes(int(x) & 0xff for x in parts)


def bytes_to_int_le(b: bytes) -> int:
    x = 0
    for i, v in enumerate(b):
        x |= v << (8 * i)
    return x


def solve_gf2(cols, rhs: int) -> int:
    """
    Solve linear system over GF(2).

    cols[i] is the output-difference column caused by toggling input bit i.
    rhs is target ^ baseline.

    Returns combo bitmask: input bits to set.
    """
    basis = {}

    for i, c in enumerate(cols):
        v = c
        combo = 1 << i

        while v:
            p = v.bit_length() - 1
            if p not in basis:
                basis[p] = (v, combo)
                break
            v ^= basis[p][0]
            combo ^= basis[p][1]

    print(f"[*] rank = {len(basis)} / {N_BITS}")

    v = rhs
    combo = 0

    while v:
        p = v.bit_length() - 1
        if p not in basis:
            raise RuntimeError(f"no solution; missing pivot bit {p}")
        v ^= basis[p][0]
        combo ^= basis[p][1]

    return combo

# python solve.py ./barely-on-time
def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} ./barely-on-time", file=sys.stderr)
        return 1

    binary = os.path.realpath(sys.argv[1])

    if not os.path.exists(binary):
        print(f"[-] binary not found: {binary}", file=sys.stderr)
        return 1

    os.chmod(binary, os.stat(binary).st_mode | 0o111)

    with tempfile.TemporaryDirectory(prefix="bot_solve_") as td:
        print("[*] compiling ptrace helper")
        helper = build_helper(binary, td)

        print("[*] querying baseline")
        f0 = query(helper, b"")

        # We need 504 columns.
        # Avoid NUL in argv:
        #   bit 0: use base byte 0x02, toggle to 0x03
        #   bits 1..7: use base byte 0x01, toggle to nonzero bytes
        base1 = bytearray([1] * N_INPUT)
        base2 = bytearray([2] * N_INPUT)

        fbase1 = query(helper, bytes(base1))
        fbase2 = query(helper, bytes(base2))

        cols = []

        print("[*] collecting GF(2) columns")
        for j in range(N_BITS):
            pos = j // 8
            bit = j % 8

            if bit == 0:
                base = bytearray(base2)
                fb = fbase2
            else:
                base = bytearray(base1)
                fb = fbase1

            base[pos] ^= 1 << bit
            fv = query(helper, bytes(base))

            diff = bytes(a ^ b for a, b in zip(fb, fv))
            cols.append(bytes_to_int_le(diff))

            if (j + 1) % 32 == 0 or j + 1 == N_BITS:
                print(f"    {j + 1:3d}/{N_BITS}")

        print("[*] solving target internal vector = 0xff * 64")
        rhs = bytes_to_int_le(bytes(x ^ 0xff for x in f0))
        combo = solve_gf2(cols, rhs)

        sol = bytearray(N_INPUT)
        for i in range(N_BITS):
            if (combo >> i) & 1:
                sol[i // 8] ^= 1 << (i % 8)

        # Program uses strlen and zero-pads internally, so strip trailing NULs.
        flag_bytes = bytes(sol).rstrip(b"\x00")
        flag = flag_bytes.decode("ascii")

        print(f"[+] flag = {flag}")

        print("[*] verifying with original binary")
        p = subprocess.run(
            [binary, flag],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )

        print(p.stdout.strip())
        if "Correct! Yay!" not in p.stdout:
            print("[-] verification failed", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())