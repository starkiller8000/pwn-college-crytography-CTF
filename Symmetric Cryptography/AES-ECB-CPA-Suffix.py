from pwn import *
import string

p = process("/challenge/run")

def send_choice(choice):
    p.sendlineafter("Choice? ", str(choice))

def encrypt_custom(pt: bytes):
    send_choice(1)
    p.sendlineafter("Data? ", pt.decode())
    p.recvuntil("Result: ")
    return bytes.fromhex(p.recvlineS().strip())

def encrypt_flag_byte(index):
    send_choice(2)
    p.sendlineafter("Length? ",str(index))
    p.recvuntil("Result: ")
    return bytes.fromhex(p.recvlineS().strip())

# Printable characters list
charset = string.printable.strip()
flag = "}"
flagIndex = 2
breakOuter = False
while True:
    for ch in charset:
        temp = ch + flag
        ct = encrypt_custom(temp.encode())

        if encrypt_flag_byte(flagIndex) == ct:
            flag = temp
            print(f"[+] {flag}")

            flagIndex+=1

            if ch == "{":
                breakOuter = True
            break 
    if breakOuter:
        break
    
flag = "pwn.college{" + flag
print(f"[*] Final flag is: {flag}")