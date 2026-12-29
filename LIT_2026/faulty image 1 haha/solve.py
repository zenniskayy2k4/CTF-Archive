from pathlib import Path

data = Path("corrupt.png").read_bytes()
recovered = data.replace(b"haha", b"")
Path("flag.png").write_bytes(recovered)

# python solve.py