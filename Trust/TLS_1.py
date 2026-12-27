#!/usr/bin/env python3
from pwn import *
import json
import base64
from Crypto.Hash import SHA256
from Crypto.Util.number import getPrime, long_to_bytes

# Set logging level to info to see the progress
context.log_level = 'info'

# Start the challenge process
p = process("/challenge/run")

# 1. SCRAPE DATA FROM CHALLENGE
# Extract the root private key 'd'
p.recvuntil(b"root key d: ")
root_d_hex = p.recvline().strip().decode()
root_d = int(root_d_hex, 16)

# Extract the root certificate to get the modulus 'n'
p.recvuntil(b"root certificate (b64): ")
root_cert_b64 = p.recvline().strip().decode()
root_cert_json = json.loads(base64.b64decode(root_cert_b64))
root_n = root_cert_json["key"]["n"]

log.info(f"Root Key D intercepted.")
log.info(f"Root Modulus N intercepted.")

# 2. GENERATE OUR OWN USER RSA KEYPAIR
# The challenge requires 2^512 < n < 2^1024. 
log.info("Generating internal RSA keypair for decryptpn...")
prime_p = getPrime(384)
prime_q = getPrime(384)

user_n = prime_p * prime_q
user_e = 65537

phi = (prime_p - 1) * (prime_q - 1)
user_d = pow(user_e, -1, phi)

# 3. CONSTRUCT FORGED USER CERTIFICATE
user_certificate = {
    "name": "gemini_hacker",
    "key": {"e": user_e, "n": user_n},
    "signer": "root"
}

cert_data = json.dumps(user_certificate).encode()
cert_hash = SHA256.new(cert_data).digest()

# Sign the hash using the root's private key
# Challenge code uses: int.from_bytes(hash, "little")
hash_int = int.from_bytes(cert_hash, "little")
sig_int = pow(hash_int, root_d, root_n)
sig_bytes = sig_int.to_bytes(256, "little")

# 4. SEND FORGED DATA TO CHALLENGE
log.info("Sending forged certificate and signature...")
p.sendlineafter(b"user certificate (b64): ", base64.b64encode(cert_data))
p.sendlineafter(b"user certificate signature (b64): ", base64.b64encode(sig_bytes))

# 5. CAPTURE AND DECRYPT FLAG
p.recvuntil(b"secret ciphertext (b64): ")
cipher_b64 = p.recvline().strip().decode()
cipher_bytes = base64.b64decode(cipher_b64)

# Decrypt: flag = ciphertext^d mod n
cipher_int = int.from_bytes(cipher_bytes, "little")
flag_int = pow(cipher_int, user_d, user_n)

# Reconstruct the string using 'little' endian to fix the reversal
# and strip the null bytes from the 256-byte buffer.
flag = flag_int.to_bytes(256, "little").rstrip(b'\x00').decode(errors='ignore')

success(f"FLAG: {flag}")

# Close the process
p.close()