from base64 import b64encode, b64decode
import requests 
import string

url = "http://challenge.localhost/"

charset = string.printable.strip()

print("[*] Building lookup table...")
lookup= {}

# Build look up table
for ch in charset:
    try:
        query_param = f"'{ch}'" # Avoid breaking the SQL string with unsafe chars
        r = requests.get(url, params={"query": query_param})

        parts = r.text.split("<pre>")
        if len(parts) < 3:
            print(f"[!] Skipping char: {repr(ch)} - malformed response")
            continue
        ct = parts[2].split("</pre>")[0].strip()
        lookup[b64decode(ct)] = ch
    except Exception as e:
        print(f"[!] Error with char {repr(ch)}: {e}")

print(f"[+] Lookup table built with {len(lookup)} entries")

# Extract flag
flag = "pwn.college{"
i = len(flag) + 1 # for sql index

while True:
    try:
        r = requests.get(url, params={"query": f"substr(flag,{i},1)"})
        parts = r.text.split("<pre>")
        if len(parts) < 3:
            print(f"[!] Failed to extract flag[{i}] - malformed response")
            break
        ct = parts[2].split("</pre>")[0].strip()
        ch = lookup.get(b64decode(ct))

        if not ch:
            print(f"[!] Unknown character at position {i}, ciphertext: {ct}")
            break

        flag += ch 
        print(f"[+] {flag}")

        if ch == "}":
            break
        i += 1
    except Exception as e:
        print(f"[!] Error on index {i}: {e}")
        break

print(f"\n Final flag: {flag}")