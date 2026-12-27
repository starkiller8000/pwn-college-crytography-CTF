import base64
import hashlib
import itertools
import string

challenge_b64 = "UL4FR+lx/TDVNkuGGF5QlAsvxGz9PugISAr7gtXs58I="
challenge = base64.b64decode(challenge_b64)

# characters to brute-force — adjust if needed
charset = string.ascii_letters + string.digits

print("[*] Searching...")

for length in range(1, 10):
    print(f"[*] Trying length = {length}")
    for items in itertools.product(charset, repeat=length):
        items_joined = "".join(items).encode()
        h = hashlib.sha256(challenge + items_joined).digest()

        if h.startswith(b"\x00\x00"):
            print("[+] FOUND!")
            print("Items:", items_joined)
            print("Response (b64):", base64.b64encode(items_joined).decode())
            exit()

print("[-] No solution found (increase length or charset).")