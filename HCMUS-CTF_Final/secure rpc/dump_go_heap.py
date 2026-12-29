from pathlib import Path
import sys

pid = sys.argv[1]
out_dir = Path(sys.argv[2])
out_dir.mkdir(exist_ok=True)

maps = Path(f"/proc/{pid}/maps").read_text().splitlines()
mem = open(f"/proc/{pid}/mem", "rb", buffering=0)

for i, line in enumerate(maps):
    if "[anon: Go:" not in line and "[heap]" not in line:
        continue
    if "rw-p" not in line:
        continue
    rng = line.split()[0]
    start_s, end_s = rng.split("-")
    start = int(start_s, 16)
    end = int(end_s, 16)
    mem.seek(start)
    data = mem.read(end - start)
    name = line.split("[", 1)[1].split("]", 1)[0].replace(":", "").replace(" ", "_")
    path = out_dir / f"{i:02d}_{name}_{start_s}-{end_s}.bin"
    path.write_bytes(data)
    print(path, len(data))
