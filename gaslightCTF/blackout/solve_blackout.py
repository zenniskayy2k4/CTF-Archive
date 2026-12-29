#!/usr/bin/env python3
import re
import sys
import subprocess
from pathlib import Path

if len(sys.argv) != 2:
    print(f"Usage: {sys.argv[0]} recovered_file.pdf")
    sys.exit(1)

pdf = Path(sys.argv[1])
if not pdf.is_file():
    print(f"[-] file not found: {pdf}")
    sys.exit(1)

# The PDF is visually blacked out, but the text layer is still there.
# Use pdftotext to extract that hidden layer, then grep the flag pattern.
try:
    text = subprocess.check_output(["pdftotext", str(pdf), "-"], stderr=subprocess.DEVNULL).decode("utf-8", "ignore")
except FileNotFoundError:
    print("[-] pdftotext is required. Install poppler-utils.")
    sys.exit(1)

m = re.search(r"gaslightCTF\{[^}\s]+\}", text)
if not m:
    print("[-] flag not found")
    sys.exit(1)

print(m.group(0))
