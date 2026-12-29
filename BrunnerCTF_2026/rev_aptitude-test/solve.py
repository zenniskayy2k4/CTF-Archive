#!/usr/bin/env python3
from pathlib import Path
import struct, ctypes, math

KEY = b"BrunnerAimTrainer-static-key"
MAGIC = b"BRUNNER-AIM-1\x00"
MASK64 = (1 << 64) - 1
TOTAL_MS = 3_600_000

def f32(x):
    return ctypes.c_float(x).value

def crypt(data: bytes) -> bytes:
    b = bytearray(data)
    for i in range(len(b)):
        b[i] ^= KEY[i % len(KEY)] ^ ((17 * i) & 0xff)
    return bytes(b)

def xs64(x: int) -> int:
    x &= MASK64
    x ^= (x << 13) & MASK64
    x ^= x >> 7
    x ^= (x << 17) & MASK64
    return x & MASK64

def progress_at(ms: int) -> float:
    # Decompiled formula: elapsed / total, as f32, clamped to 1.0
    p = f32(f32(ms / 1000.0) / f32(TOTAL_MS / 1000.0))
    return min(1.0, p)

def radius_at(ms: int) -> int:
    p = progress_at(ms)
    r = f32(f32(3.0 - 32.0) * p + f32(32.0))
    # Rust float-to-int saturates; all values are small positive here.
    return int(r)

def lifetime_ms_at(ms: int) -> int:
    p = progress_at(ms)
    sec0 = f32(1.0 + 250_000_000 / 1_000_000_000.0)  # 1.25s
    sec1 = f32(0.0 + 10_000_000 / 1_000_000_000.0)   # 0.01s
    sec = f32(f32(sec1 - sec0) * p + sec0)
    return int(f32(sec * 1000.0))

def interval_ms_at(ms: int) -> float:
    p = progress_at(ms)
    sec0 = f32(0.750)
    sec1 = f32(0.150)
    sec = f32(f32(sec1 - sec0) * p + sec0)
    return float(f32(sec * 1000.0))

def target_for_state(state: int, width: int, height: int, radius: int):
    s1 = xs64(state)
    x_span = width - radius * 2
    if x_span < 2:
        x_span = 1
    x_off = (s1 & 0xffffffff) % x_span

    s2 = xs64(s1)
    y_span = (height - radius) - 0x46
    if y_span < 2:
        y_span = 1
    y = (s2 & 0xffffffff) % y_span + 0x46
    x = x_off + radius
    return s2, x, y

def build(score: int = 9375, seed: int = 0x1337133713371337, width: int = 1000, height: int = 700) -> bytes:
    n = score
    state = seed | 1

    plain = bytearray()
    plain += MAGIC
    plain += struct.pack('<QIIIII', seed, width, height, score, n, n)

    clicks = bytearray()
    targets = bytearray()

    # First target can be spawned immediately because last_spawn_time is initialized to now - 2s.
    spawn_ms = 0
    last_click_ms = -2000

    # Small deterministic click jitter.  Keep inside all targets, including radius 3.
    jitter_state = seed ^ 0xA17E57

    for i in range(n):
        if i == 0:
            spawn_ms = 0
        else:
            # Game waits after the previous click/removal, then spawns when the current interval has elapsed.
            # Solve roughly, then ceil to milliseconds.  Timer granularity is ignored by server-side rules.
            t = max(last_click_ms, spawn_ms)
            for _ in range(4):
                t = last_click_ms + interval_ms_at(int(t))
            spawn_ms = int(math.ceil(t))
            if spawn_ms >= TOTAL_MS:
                # Keep records inside the game duration if caller asks too many entries.
                spawn_ms = TOTAL_MS - 1

        radius = radius_at(spawn_ms)
        state, x, y = target_for_state(state, width, height, radius)
        expiration_ms = spawn_ms + lifetime_ms_at(spawn_ms)

        # Click very soon but not exactly at spawn.  Add mild variation for anti-bot heuristics.
        jitter_state = xs64(jitter_state)
        delay = 3 + (jitter_state % 11)  # 3..13ms
        click_ms = spawn_ms + delay
        if click_ms >= expiration_ms:
            click_ms = spawn_ms

        # Deterministic jitter within radius; for small radius use center.
        if radius >= 6:
            jitter_state = xs64(jitter_state)
            dx = int(jitter_state % 5) - 2
            jitter_state = xs64(jitter_state)
            dy = int(jitter_state % 5) - 2
        else:
            dx = dy = 0
        cx, cy = x + dx, y + dy

        clicks += struct.pack('<QIIII', int(click_ms), int(cx), int(cy), width, height)
        targets += struct.pack('<QIIIIIQ', int(spawn_ms), int(x), int(y), int(radius), width, height, int(expiration_ms))
        last_click_ms = int(click_ms)

    plain += clicks + targets
    assert len(plain) == 42 + n * 60, len(plain)
    return crypt(plain)

def parse_plain(data):
    dec = crypt(data)
    seed,width,height,score,clicks,targets = struct.unpack_from('<QIIIII', dec, 14)
    print('size:', len(data))
    print('magic:', dec[:14])
    print('header:', (seed,width,height,score,clicks,targets))
    off = 42 + clicks * 24
    print('target0:', struct.unpack_from('<QIIIIIQ', dec, off))
    print('click0:', struct.unpack_from('<QIIII', dec, 42))
    if targets > 1:
        print('target1:', struct.unpack_from('<QIIIIIQ', dec, off + 36))
        print('click1:', struct.unpack_from('<QIIII', dec, 42 + 24))

if __name__ == '__main__':
    out = build()
    Path('/mnt/data/aim-score-v4.bin').write_bytes(out)
    Path('aim-score.bin').write_bytes(out)
    parse_plain(out)
