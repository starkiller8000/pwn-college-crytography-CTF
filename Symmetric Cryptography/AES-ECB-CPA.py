from pwn import *
import string 

context.log_level = 'error'
p = process("/challenge/run")

def send_choice(choice):
    p.sendlineafter("Choice?", str(choice))

def encrypt_custom(pt: bytes):
    send_choice(1)
    p.sendlineafter("Data?", pt.decode())
    p.recvuntil("Result: ")
    return bytes.fromhex(p.recvlineS().strip())

def encrypt_flag_byte(index):
    send_choice(2)
    p.sendlineafter("Index?", str(index))
    p.sendlineafter("Length?", "1")
    p.recvuntil("Result: ")
    return bytes.fromhex(p.recvlineS().strip())

# Printable characters list
charset = string.printable.strip()

print("[*] Building lookup table...")
lookup = {}
for ch in charset:
    ct = encrypt_custom(ch.encode())
    lookup[ct] = ch

if '}' not in charset:
    ct = encrypt_custom(b'}')
    lookup[ct] = '}'

flag = "pwn.college{"
i = len(flag)

while True:
    ct = encrypt_flag_byte(i)
    ch = lookup.get(ct)

    if not ch:
        flag += '?'
        print(f"[!] Unknown character at index {i}")
        break

    flag += ch
    print(f"[+] {flag}")

    if ch == '}':
        break

    i +=1

print(f"\n[*] Final flag: {flag}")