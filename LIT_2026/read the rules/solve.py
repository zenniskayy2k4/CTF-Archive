#!/usr/bin/env python3
"""
Solver for misc/read the rules

Usage:
    python3 solve_read_the_rules.py grid.gif permutation.txt

Dependencies:
    pip install pillow numpy
"""

from __future__ import annotations

import argparse
import itertools
import string
from pathlib import Path

import numpy as np
from PIL import Image, ImageSequence


BASE_NEIGHBORS = [
    (-1, -1),  # NW
    (-1,  0),  # N
    (-1,  1),  # NE
    ( 0, -1),  # W
    ( 0,  1),  # E
    ( 1, -1),  # SW
    ( 1,  0),  # S
    ( 1,  1),  # SE
]


def load_permutation(path: Path) -> np.ndarray:
    values = np.array(
        [int(x) for x in path.read_text(encoding="utf-8").split()],
        dtype=np.uint16,
    )

    if values.size != 256:
        raise ValueError(f"Expected 256 permutation entries, got {values.size}")

    if set(values.tolist()) != set(range(256)):
        raise ValueError("The supplied list is not a permutation of 0..255")

    return values


def detect_cell_size(frame: np.ndarray) -> int:
    """
    Find the largest square block size for which every block is uniform.
    The provided GIF is 384x384 but represents a 64x64 grid with 6x6 pixels
    per logical cell.
    """
    height, width = frame.shape
    candidates = [
        size
        for size in range(1, min(height, width) + 1)
        if height % size == 0 and width % size == 0
    ]

    valid = []
    for size in candidates:
        reshaped = frame.reshape(
            height // size, size,
            width // size, size,
        )
        first = reshaped[:, :1, :, :1]
        if np.all(reshaped == first):
            valid.append(size)

    if not valid:
        raise ValueError("Could not infer a uniform logical-cell size")

    return max(valid)


def load_states(path: Path) -> tuple[np.ndarray, int]:
    image = Image.open(path)

    raw_frames = [
        np.asarray(frame.convert("L"), dtype=np.uint8)
        for frame in ImageSequence.Iterator(image)
    ]

    if len(raw_frames) < 2:
        raise ValueError("The GIF must contain at least two frames")

    cell_size = detect_cell_size(raw_frames[0])

    states = []
    for frame in raw_frames:
        # Sample one pixel from each uniform logical cell.
        state = (frame[::cell_size, ::cell_size] > 127).astype(np.uint8)
        states.append(state)

    states_array = np.stack(states)

    if states_array.shape[1] != states_array.shape[2]:
        raise ValueError("Expected a square automaton grid")

    return states_array, cell_size


def infer_rule(states: np.ndarray) -> np.ndarray:
    """
    Infer the 256-bit Boolean rule table from all observed transitions.

    A neighborhood is encoded using BASE_NEIGHBORS, one bit per neighbor.
    Toroidal wrapping is implemented with numpy.roll().
    """
    rule = np.full(256, -1, dtype=np.int16)

    for current, following in zip(states[:-1], states[1:]):
        neighborhood = np.zeros(current.shape, dtype=np.uint16)

        for bit, (dy, dx) in enumerate(BASE_NEIGHBORS):
            shifted = np.roll(np.roll(current, -dy, axis=0), -dx, axis=1)
            neighborhood |= shifted.astype(np.uint16) << bit

        for index in range(256):
            mask = neighborhood == index
            if not np.any(mask):
                continue

            outputs = np.unique(following[mask])
            if outputs.size != 1:
                raise ValueError(
                    f"Rule conflict inside one frame for neighborhood {index}"
                )

            output = int(outputs[0])

            if rule[index] == -1:
                rule[index] = output
            elif rule[index] != output:
                raise ValueError(
                    f"Rule conflict across frames for neighborhood {index}"
                )

    missing = np.flatnonzero(rule < 0)
    if missing.size:
        raise ValueError(
            f"Could not observe all rule entries; missing {missing.tolist()}"
        )

    return rule.astype(np.uint8)


def remap_rule(rule: np.ndarray, bit_permutation: tuple[int, ...]) -> np.ndarray:
    """
    Convert a rule table from BASE_NEIGHBORS bit numbering to a candidate
    bit numbering.

    Candidate bit j corresponds to base bit bit_permutation[j].
    """
    candidate_indices = np.arange(256, dtype=np.uint16)
    base_indices = np.zeros(256, dtype=np.uint16)

    for candidate_bit, base_bit in enumerate(bit_permutation):
        base_indices |= (
            ((candidate_indices >> candidate_bit) & 1) << base_bit
        )

    return rule[base_indices]


def bits_to_bytes(bits: np.ndarray) -> bytes:
    if bits.size % 8 != 0:
        raise ValueError("Bit stream length is not divisible by 8")

    return np.packbits(bits, bitorder="big").tobytes()


def score_plaintext(data: bytes) -> int:
    score = 0

    for byte in data:
        if 32 <= byte < 127:
            score += 2
        else:
            score -= 10

        if chr(byte) in string.ascii_letters + string.digits + "_{}-":
            score += 2

    if data.startswith(b"LITCTF{"):
        score += 1000

    if data.endswith(b"}"):
        score += 50

    return score


def recover_message(
    rule: np.ndarray,
    extraction_permutation: np.ndarray,
) -> tuple[bytes, tuple[int, ...]]:
    """
    The challenge does not state which of the eight neighbors is assigned
    to which bit of the rule-table index, so try all 8! possibilities.

    For each candidate:
      1. remap the inferred 256-bit rule,
      2. read bits in the supplied permutation order,
      3. pack bits MSB-first,
      4. score the resulting 32-byte plaintext.
    """
    best_score = -10**9
    best_message = b""
    best_bit_order: tuple[int, ...] | None = None

    for bit_order in itertools.permutations(range(8)):
        candidate_rule = remap_rule(rule, bit_order)
        message_bits = candidate_rule[extraction_permutation]
        message = bits_to_bytes(message_bits)
        score = score_plaintext(message)

        if score > best_score:
            best_score = score
            best_message = message
            best_bit_order = bit_order

    assert best_bit_order is not None
    return best_message, best_bit_order


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("gif", type=Path)
    parser.add_argument("permutation", type=Path)
    args = parser.parse_args()

    permutation = load_permutation(args.permutation)
    states, cell_size = load_states(args.gif)

    print(f"[+] GIF frames: {states.shape[0]}")
    print(f"[+] Logical grid: {states.shape[2]}x{states.shape[1]}")
    print(f"[+] Rendered pixels per logical cell: {cell_size}x{cell_size}")

    rule = infer_rule(states)
    print("[+] Recovered all 256 Boolean rule outputs")

    message, bit_order = recover_message(rule, permutation)

    print(f"[+] Winning neighbor-bit permutation: {bit_order}")

    try:
        decoded = message.decode("ascii")
    except UnicodeDecodeError:
        decoded = repr(message)

    print(f"[+] Flag: {decoded}")


if __name__ == "__main__":
    main()