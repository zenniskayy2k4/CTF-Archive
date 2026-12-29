import re
from pathlib import Path

challenge_tokens = Path("challenge.txt").read_text(encoding="utf-8").split()
check_src = Path("check.py").read_text(encoding="utf-8")
match = re.search(r'morse_code\s*=\s*"""([\s\S]*?)"""', check_src)
if not match:
    raise SystemExit("morse_code not found in check.py")
check_tokens = match.group(1).split()

print("challenge", len(challenge_tokens))
print("check", len(check_tokens))
print("same", challenge_tokens == check_tokens)
print("uniq challenge", sorted(set(challenge_tokens)))
print("uniq check", sorted(set(check_tokens)))
