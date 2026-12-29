#!/usr/bin/env python3
import torch
from PIL import Image


N = 1376
CHUNK = 32
HALF = 16
INPUT_BITS = 37 * 37


def run_block(model, bits, first_layer):
    x = torch.tensor(bits, dtype=torch.float32)
    with torch.no_grad():
        for layer in model[first_layer:first_layer + 6]:
            x = layer(x)
    return x.round().to(torch.uint8).numpy()


def target_from_checker(model):
    w = model[196].weight.detach()
    target = torch.zeros(N, dtype=torch.uint8)
    for row in range(N):
        col = torch.nonzero(w[row], as_tuple=False).item()
        target[row] = 1 if w[row, col] > 0 else 0
    return target.numpy()


def invert_regular_round(model, after, first_layer):
    prev = after.copy()

    # Feistel layout per 32-bit chunk:
    #   after_left  = prev_right xor F(prev_left, round_key)
    #   after_right = prev_left
    #
    # Query the neural block with prev_right = 0 to recover F(prev_left, key),
    # then xor it away.
    probe = after.copy() * 0
    for base in range(0, N, CHUNK):
        old_left = after[base + HALF:base + CHUNK]
        probe[base:base + HALF] = old_left

    f = run_block(model, probe, first_layer)

    for base in range(0, N, CHUNK):
        old_left = after[base + HALF:base + CHUNK]
        old_right = after[base:base + HALF] ^ f[base:base + HALF]
        prev[base:base + HALF] = old_left
        prev[base + HALF:base + CHUNK] = old_right

    return prev


def invert_first_round(model, after):
    prev = after.copy() * 0

    # The first round starts from the 1369 image bits. The remaining seven bits
    # of the 1376-bit Feistel state are implicit zero padding.
    probe = torch.zeros(INPUT_BITS, dtype=torch.uint8).numpy()
    for base in range(0, N, CHUNK):
        old_left = after[base + HALF:base + CHUNK]
        prev[base:base + HALF] = old_left
        end = min(base + HALF, INPUT_BITS)
        if base < INPUT_BITS:
            probe[base:end] = old_left[:end - base]

    f = run_block(model, probe, 4)

    for base in range(0, N, CHUNK):
        old_right = after[base:base + HALF] ^ f[base:base + HALF]
        prev[base + HALF:base + CHUNK] = old_right

    return prev


def main():
    model = torch.load("model.pt", map_location="cpu", weights_only=False)

    state = target_from_checker(model)

    for first_layer in range(190, 9, -6):
        state = invert_regular_round(model, state, first_layer)

    state = invert_first_round(model, state)
    image_bits = state[:INPUT_BITS]
    padding = state[INPUT_BITS:]

    print(f"padding bits: {padding.tolist()}")
    if padding.any():
        raise SystemExit("unexpected non-zero padding; inversion layout is wrong")

    # run.py maps dark pixels (<=127) to bit 1 and light pixels (>=128) to bit 0.
    pixels = (1 - image_bits).reshape(37, 37) * 255
    Image.fromarray(pixels.astype("uint8"), "L").save("image.png")

    with torch.no_grad():
        x = torch.tensor(pixels.flatten(), dtype=torch.float32)
        y = model(x)
    print(f"model(image.png) = {float(y)}")
    print("wrote image.png")


if __name__ == "__main__":
    main()
