#!/bin/sh
stdbuf -i0 -o0 -e0 ./starlink
EXIT=$?
if [ $EXIT -ne 0 ]; then
    SIG=$((EXIT - 128))
    echo "[CRASH] exit=$EXIT signal=$SIG" >&2
    case $SIG in
        11) echo "[CRASH] SIGSEGV - Segmentation fault (bad memory access)" >&2 ;;
        6)  echo "[CRASH] SIGABRT - Aborted" >&2 ;;
        14) echo "[CRASH] SIGALRM - Alarm timeout fired!" >&2 ;;
        4)  echo "[CRASH] SIGILL - Illegal instruction" >&2 ;;
        8)  echo "[CRASH] SIGFPE - Floating point exception" >&2 ;;
        *)  echo "[CRASH] Unknown signal $SIG" >&2 ;;
    esac
fi