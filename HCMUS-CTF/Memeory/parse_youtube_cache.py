import html
import re
from pathlib import Path


data = Path("youtube_page.html").read_text(encoding="utf-8", errors="replace")

patterns = [
    ("html title", r"<title>(.*?)</title>"),
    ("first title run", r'"title":\{"runs":\[\{"text":"([^"]+)'),
    ("videoDetails", r'"videoDetails":\{(.*?)"isLiveContent"'),
]

for name, pattern in patterns:
    print(f"== {name} ==")
    match = re.search(pattern, data, re.S)
    if not match:
        print("NO")
        continue
    print(html.unescape(match.group(1)[:1500]))

for term in [
    "Khô Gà Miễn Phí",
    "Duck Batman",
    "shortDescription",
    "keywords",
    "videoId",
    "kho ga free",
    "cột",
]:
    idx = data.find(term)
    print(f"\n== term {term!r} @ {idx} ==")
    if idx == -1:
        print("NO")
    else:
        print(html.unescape(data[max(0, idx - 400) : idx + 1000]))
