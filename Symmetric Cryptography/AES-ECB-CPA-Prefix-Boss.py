import requests
import string
from bs4 import BeautifulSoup
import base64

printable_chars = ''.join([chr(i) for i in range(32, 127)])
url = 'http://challenge.localhost:80'
reset = 'http://challenge.localhost:80/reset'
flag = "pwn.college{"
prefixlen = 2
blocks = 1

while True:
    rreset = requests.post(reset)
    payload = "a" * prefixlen
    data = {"content": payload}
    response = requests.post(url, data=data)
    soup = BeautifulSoup(response.text, 'html.parser')
    pre_tags = soup.find_all("pre")
    if len(pre_tags) >= 1:
        encrypted_result = pre_tags[0].text.strip()
    real_flag = base64.b64decode(encrypted_result)[(blocks-1)*16: blocks*16]
    for c in printable_chars:
        payload = "a" * prefixlen + "|" + flag + c
        data = {"content": payload}
        response = requests.post(url, data=data)
        soup = BeautifulSoup(response.text, 'html.parser')
        pre_tags = soup.find_all("pre")
        if len(pre_tags) >= 1:
            encrypted_result = pre_tags[0].text.strip()
        encrypted_result = base64.b64decode(encrypted_result)[(blocks-1)*16: blocks*16]
        if encrypted_result == real_flag:
            flag = flag + c
            print(flag)
            prefixlen -= 1
            if prefixlen < 0:
                prefixlen = 15
                blocks += 1
            break
    if c == '}':
        break
