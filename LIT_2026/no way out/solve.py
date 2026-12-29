#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import urllib.request
from pathlib import Path
from typing import Any, Optional

DEFAULT_URL = (
    "https://docs.google.com/forms/d/e/"
    "1FAIpQLSefY-2yl4K8sLVPfLC_dP_rcptiC4hIErktvVfPmb5eIT2k-w/viewform"
)

FIRST = -1
NEXT = -2
SUBMIT = -3


def load_html(source: str) -> str:
    if source.startswith(("http://", "https://")):
        req = urllib.request.Request(source, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as response:
            return response.read().decode("utf-8", errors="replace")
    return Path(source).read_text(encoding="utf-8", errors="replace")


def extract_data(html: str) -> list[Any]:
    match = re.search(
        r"var\s+FB_PUBLIC_LOAD_DATA_\s*=\s*(\[.*?\]);\s*</script>",
        html,
        re.S,
    )
    if not match:
        match = re.search(r"FB_PUBLIC_LOAD_DATA_\s*=\s*(\[.*\])\s*;", html, re.S)
    if not match:
        raise ValueError("FB_PUBLIC_LOAD_DATA_ was not found")
    return json.loads(match.group(1))


def walk_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for child in value:
            yield from walk_strings(child)
    elif isinstance(value, dict):
        for child in value.values():
            yield from walk_strings(child)


def recover_prefix(items: list[Any]) -> str:
    candidates = [s for s in walk_strings(items) if s.startswith("LITCTF{")]
    if not candidates:
        raise ValueError("flag prefix not found")
    return max(candidates, key=len)


def recover_seven_chars(items: list[Any]) -> str:
    result: dict[int, str] = {}
    for item in items:
        title = item[1] if len(item) > 1 else None
        if not isinstance(title, str):
            continue
        match = re.search(r"\((\d+)/7\)", title)
        if not match:
            continue

        position = int(match.group(1))
        options = item[4][0][1]
        destination_counts: dict[int, int] = {}
        for option in options:
            destination = option[2]
            destination_counts[destination] = destination_counts.get(destination, 0) + 1
        trap = max(destination_counts, key=destination_counts.get)
        good = [option[0] for option in options if option[2] != trap]
        if len(good) != 1:
            raise ValueError(f"ambiguous question {position}: {good}")
        result[position] = good[0]

    return "".join(result[position] for position in range(1, 8))


def build_pages(items: list[Any]) -> list[dict[str, Any]]:
    # Google Forms has an implicit first page before the first section header.
    pages: list[dict[str, Any]] = [
        {
            "id": FIRST,
            "title": "FIRST",
            "description": None,
            "prev_action": NEXT,
            "items": [],
        }
    ]

    for item in items:
        if len(item) > 3 and item[3] == 8:
            action = item[5] if len(item) > 5 and item[5] is not None else NEXT
            pages.append(
                {
                    "id": item[0],
                    "title": item[1],
                    "description": item[2],
                    # Important: field 5 belongs to this page header but controls
                    # how the PREVIOUS page exits.
                    "prev_action": action,
                    "items": [],
                }
            )
        else:
            pages[-1]["items"].append(item)

    id_to_index = {page["id"]: index for index, page in enumerate(pages)}

    # This mirrors python-gforms' Page._resolve_actions(): the action stored on
    # the next physical page determines the outgoing edge of the current page.
    for index, page in enumerate(pages):
        if index + 1 >= len(pages):
            page["next"] = None
            continue

        next_physical = pages[index + 1]
        action = next_physical["prev_action"]
        if action == SUBMIT:
            page["next"] = None
        elif action == NEXT:
            page["next"] = index + 1
        else:
            if action not in id_to_index:
                raise ValueError(f"unknown target page id: {action}")
            page["next"] = id_to_index[action]

    return pages


def walk_page_descriptions(
    pages: list[dict[str, Any]], start: int
) -> tuple[list[str], Optional[int]]:
    descriptions: list[str] = []
    seen: set[int] = set()
    current: Optional[int] = start

    while current is not None and current not in seen:
        seen.add(current)
        description = pages[current]["description"]
        if isinstance(description, str):
            descriptions.append(description)
        current = pages[current]["next"]

    return descriptions, current


def solve(source: str):
    data = extract_data(load_html(source))
    items = data[1][1]

    prefix = recover_prefix(items)
    seven = recover_seven_chars(items)
    pages = build_pages(items)

    middle_index = next(
        index
        for index, page in enumerate(pages)
        if page["description"] == "_th3_f0rm_"
    )

    path, cycle_at = walk_page_descriptions(pages, middle_index)
    if cycle_at is not None:
        raise ValueError(f"future path loops at page index {cycle_at}")

    middle = path[0]
    tokens = [part for part in path[1:] if re.fullmatch(r"[A-Za-z0-9]{2}", part)]
    closing = "}" if any("}" in part for part in path[1:]) else ""
    suffix = "".join(tokens) + closing
    flag = prefix + seven + middle + suffix

    return flag, pages, middle_index


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", nargs="?", default=DEFAULT_URL)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    flag, pages, middle_index = solve(args.source)

    if args.verbose:
        print("[+] Correct page graph (field 5 is prev_action, not current next):")
        current: Optional[int] = middle_index
        seen: set[int] = set()
        while current is not None and current not in seen:
            seen.add(current)
            page = pages[current]
            print(
                f"    page {current:02d} id={page['id']}: "
                f"{page['description']!r} -> {page['next']}"
            )
            current = page["next"]

    print(f"[+] Flag: {flag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())