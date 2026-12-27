#!/usr/bin/env python3
from pwn import *
import json
import base64
import os
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.number import getPrime, bytes_to_long

context.log_level = 'info'

io = process("/challenge/run")

# --- 1. SCRAPE INITIAL DATA ---
io.recvuntil(b"p: ")
p = int(io.recvline().strip(), 16)
io.recvuntil(b"g: ")
g = int(io.recvline().strip(), 16)

io.recvuntil(b"root key d: ")
root_d = int(io.recvline().strip(), 16)

io.recvuntil(b"root certificate (b64): ")
root_cert_json = json.loads(base64.b64decode(io.recvline().strip()))
root_n = root_cert_json["key"]["n"]

io.recvuntil(b"name: ")
target_name = io.recvline().strip().decode()

io.recvuntil(b"A: ")
A = int(io.recvline().strip(), 16)

# --- 2. DIFFIE-HELLMAN KEY EXCHANGE ---
# Generate B such that B > 2**1024
b = bytes_to_long(os.urandom(256))
B = pow(g, b, p)
while B <= 2**1024:
    b = bytes_to_long(os.urandom(256))
    B = pow(g, b, p)

io.sendlineafter(b"B: ", hex(B).encode())

# Derive AES Key
s = pow(A, b, p)
aes_key = SHA256.new(s.to_bytes(256, "little")).digest()[:16]
log.info(f"Derived AES Key: {aes_key.hex()}")

# Persistent Cipher Objects to maintain CBC state (IV chaining)
cipher_enc = AES.new(aes_key, AES.MODE_CBC, iv=b"\0"*16)
cipher_dec = AES.new(aes_key, AES.MODE_CBC, iv=b"\0"*16)

def send_encrypted(payload):
    # Padding is done manually, then encrypted. 
    # The cipher object updates its internal IV automatically for the next call.
    encrypted = cipher_enc.encrypt(pad(payload, 16))
    io.sendline(base64.b64encode(encrypted))

# --- 3. CREATE RSA KEY & FORGE CERTIFICATE ---
user_p, user_q = getPrime(384), getPrime(384)
user_n = user_p * user_q
user_e = 65537
user_d = pow(user_e, -1, (user_p-1)*(user_q-1))

user_cert = {
    "name": target_name,
    "key": {"e": user_e, "n": user_n},
    "signer": "root"
}
user_cert_data = json.dumps(user_cert).encode()
cert_hash = SHA256.new(user_cert_data).digest()
cert_sig = pow(int.from_bytes(cert_hash, "little"), root_d, root_n).to_bytes(256, "little")

# --- 4. SIGN HANDSHAKE ---
handshake_data = (
    target_name.encode().ljust(256, b"\0") +
    A.to_bytes(256, "little") +
    B.to_bytes(256, "little")
)
h_hash = SHA256.new(handshake_data).digest()
h_sig = pow(int.from_bytes(h_hash, "little"), user_d, user_n).to_bytes(256, "little")

# --- 5. EXECUTE ENCRYPTED HANDSHAKE ---
log.info("Sending encrypted handshake...")
io.recvuntil(b"user certificate (b64): ")
send_encrypted(user_cert_data)

io.recvuntil(b"user certificate signature (b64): ")
send_encrypted(cert_sig)

io.recvuntil(b"user signature (b64): ")
send_encrypted(h_sig)

# --- 6. GET FLAG ---
io.recvuntil(b"secret ciphertext (b64): ")
ct_b64 = io.recvline().strip().decode()
ct_bytes = base64.b64decode(ct_b64)

# Decrypt using the persistent decoder (it also needs to have processed 
# the previous blocks to have the right IV, but since we are the server here,
# we just use the fresh cipher_enc's counterpart or a new one with correct IV)
flag_cipher = AES.new(aes_key, AES.MODE_CBC, iv=b"\0"*16)
flag = unpad(flag_cipher.decrypt(ct_bytes), 16)

success(f"FLAG: {flag.decode()}")