#!/usr/bin/env python3
from pwn import *
from base64 import b64encode, b64decode
import random

# 1. Setup and Public Key retrieval
n = int(open("/challenge/key-n").read(), 16)
e = int(open("/challenge/key-e").read(), 16)

target_bytes = b"flag"
target_int = int.from_bytes(target_bytes, "little")

# 2. Pick a random blinding factor 'r'
# It must be coprime to n, but for a large RSA modulus, 
# a random number is almost certainly coprime.
r = random.randint(2, n - 1)

# 3. Blind the target: M' = (M * r^e) % n
# We use pow(r, e, n) for efficiency
blinded_message_int = (target_int * pow(r, e, n)) % n

# 4. Request the signature for the blinded message
print(f"[*] Blinding with r={r}")
msg_bytes = blinded_message_int.to_bytes(256, "little")
msg_b64 = b64encode(msg_bytes).decode()

p = process(["/challenge/dispatcher", msg_b64])
output = p.recvall().decode()
sig_blinded_b64 = re.search(r"Signed command \(b64\): (.*)", output).group(1)
sig_blinded_int = int.from_bytes(b64decode(sig_blinded_b64), "little")

# 5. Unblind the signature: S = (S' * r^-1) % n
# Because S' = (M * r^e)^d = M^d * r
r_inv = pow(r, -1, n)
final_sig_int = (sig_blinded_int * r_inv) % n

# 6. Verify and send to worker
final_sig_bytes = final_sig_int.to_bytes(256, "little")
final_sig_b64 = b64encode(final_sig_bytes).decode()

print("[+] Unblinded signature recovered. Sending to worker...")
p_worker = process(["/challenge/worker", final_sig_b64])
print(p_worker.recvall().decode())