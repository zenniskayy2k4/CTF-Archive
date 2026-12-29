import sys
from pathlib import Path

from pykeepass import PyKeePass


PASSWORD = "Aww_geez_i_sure_hope_nobody_find_this_super_secret_password"
SIZES = [
    4096,
    8192,
    12288,
    16384,
    32768,
    65536,
    131072,
    262144,
    524288,
    1048576,
]


def main():
    if len(sys.argv) < 4:
        raise SystemExit(f"Usage: {sys.argv[0]} <raw> <outdir> <offset> [offset...]")

    raw_path = Path(sys.argv[1])
    outdir = Path(sys.argv[2])
    outdir.mkdir(exist_ok=True)

    with raw_path.open("rb") as raw:
        for offset_text in sys.argv[3:]:
            offset = int(offset_text, 16)
            raw.seek(offset)
            blob = raw.read(max(SIZES))
            for size in SIZES:
                candidate = outdir / f"kdbx_{offset:x}_{size}.kdbx"
                candidate.write_bytes(blob[:size])
                try:
                    kp = PyKeePass(str(candidate), password=PASSWORD)
                except Exception as exc:
                    print(f"FAIL {candidate.name}: {type(exc).__name__}: {exc}")
                    continue

                print(f"OK {candidate.name}: {len(kp.entries)} entries")
                for entry in kp.entries:
                    print("---")
                    print("title:", entry.title)
                    print("username:", entry.username)
                    print("password:", entry.password)
                    print("url:", entry.url)
                    print("notes:", entry.notes)
                return

    raise SystemExit("No carved candidate opened successfully")


if __name__ == "__main__":
    main()
