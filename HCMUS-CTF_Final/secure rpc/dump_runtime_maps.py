from pathlib import Path
import sys

pid = sys.argv[1]
out_dir = Path(sys.argv[2])
out_dir.mkdir(exist_ok=True)

maps_text = Path(f"/proc/{pid}/maps").read_text()
(out_dir / "maps.txt").write_text(maps_text)
mem = open(f"/proc/{pid}/mem", "rb", buffering=0)

for i, line in enumerate(maps_text.splitlines()):
    parts = line.split()
    rng, perms = parts[0], parts[1]
    if "r" not in perms:
        continue
    start_s, end_s = rng.split("-")
    start = int(start_s, 16)
    end = int(end_s, 16)
    # Keep the executable image, Go heap, and Go metadata. Skip huge sparse indexes.
    keep = (
        "/memfd:upx" in line
        or "[anon: Go: heap]" in line
        or "[anon: Go: immortal metadata]" in line
        or (start <= 0x400000 <= end)
        or (0x400000 <= start < 0x3E00000)
    )
    if not keep:
        continue
    try:
        mem.seek(start)
        data = mem.read(end - start)
    except OSError as exc:
        print(f"skip {start_s}-{end_s}: {exc}")
        continue
    tag = "map"
    if "[" in line:
        tag = line.split("[", 1)[1].split("]", 1)[0]
    elif "/memfd:upx" in line:
        tag = "memfd_upx"
    tag = "".join(c if c.isalnum() else "_" for c in tag)
    path = out_dir / f"{i:02d}_{start_s}-{end_s}_{tag}.bin"
    path.write_bytes(data)
    print(path, hex(start), hex(end), len(data))
