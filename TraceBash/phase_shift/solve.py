#!/usr/bin/env python3
import numpy as np
import soundfile as sf
import hashlib
import itertools

path = "challenge.flac"
x, sr = sf.read(path, dtype="float64")

if x.ndim > 1:
    x = x[:, 0]

N = 16384
block = x[:N]

NOTE_NAMES = ["C", "C#", "D", "D#", "E", "F", "F#", "G", "G#", "A", "A#", "B"]

def midi_to_freq(m):
    return 440.0 * (2 ** ((m - 69) / 12))

def midi_to_name(m):
    return NOTE_NAMES[m % 12] + str(m // 12 - 1)

# Các note mạnh trong block đầu, lấy từ spectrum.
# Đây là nơi phase bị chỉnh khác thường.
active_notes = [
    "A2",
    "E3",
    "A3",
    "C4",
    "E4",
    "A4",
    "C5",
    "E5",
]

def name_to_midi(name):
    if name[1] == "#":
        note = name[:2]
        octave = int(name[2:])
    else:
        note = name[:1]
        octave = int(name[1:])
    return (octave + 1) * 12 + NOTE_NAMES.index(note)

def phase_of_note(note):
    m = name_to_midi(note)
    f = midi_to_freq(m)
    n = np.arange(N)

    z = np.sum(block * np.exp(-1j * 2 * np.pi * f * n / sr))
    phase = (np.angle(z) + 2 * np.pi) % (2 * np.pi)
    deg = phase * 180 / np.pi

    q45 = int(round(deg / 45.0) * 45) % 360
    shift_from_270 = (q45 - 270) % 360

    return deg, q45, shift_from_270

print("[+] Phase values in first 16K block:")
absolute = []
shifts = []

for note in active_notes:
    deg, q45, shift = phase_of_note(note)
    absolute.append(q45)
    shifts.append(shift)
    print(f"    {note:3s} raw={deg:8.3f} deg   rounded={q45:3d}   shift_from_270={shift:3d}")

print()
finding_abs = "-".join(map(str, absolute))
finding_shift = "-".join(map(str, shifts))

print("[+] Absolute phase finding:")
print("    ", finding_abs)
print("    SHA256:", hashlib.sha256(finding_abs.encode()).hexdigest())
print("    Flag  :", "TBCTF{" + hashlib.sha256(finding_abs.encode()).hexdigest() + "}")

print()
print("[+] Phase-shift finding:")
print("    ", finding_shift)
print("    SHA256:", hashlib.sha256(finding_shift.encode()).hexdigest())
print("    Flag  :", "TBCTF{" + hashlib.sha256(finding_shift.encode()).hexdigest() + "}")