#!/usr/bin/env python3
import sys, zipfile, tempfile
from pathlib import Path
from nbt_tools import iter_region, chunk_blocks

def load_blocks(world):
    B = {}
    for r in (world / "region").glob("*.mca"):
        for _, _, ch in iter_region(str(r)):
            for x, y, z, n, p in chunk_blocks(ch):
                B[(x, y, z)] = (n, p)
    return B

def locate_world(root):
    return next(Path(root).rglob("level.dat")).parent

def solve(zip_path):
    with tempfile.TemporaryDirectory() as td:
        with zipfile.ZipFile(zip_path) as z:
            z.extractall(td)

        world = locate_world(td)
        B = load_blocks(world)

        xs = sorted(
            x for (x, y, z), (n, p) in B.items()
            if n == "minecraft:lever" and y == -60 and z == 13
        )

        bits = []
        for x in sorted(xs, reverse=True):
            torches = []
            for (xx, y, z), (n, p) in B.items():
                if xx == x and y == -61 and z > 13 and n == "minecraft:redstone_torch":
                    torches.append((z, p.get("lit") == "true"))

            z, lit = min(torches)
            bits.append("1" if lit else "0")

        bitstr = "".join(bits)
        text = "".join(chr(int(bitstr[i:i+8], 2)) for i in range(0, 40, 8))

        print("bits:", " ".join(bitstr[i:i+8] for i in range(0, 40, 8)))
        print("text:", text)
        print(f"flag: scriptCTF{{{text}}}")

if __name__ == "__main__":
    solve(sys.argv[1])