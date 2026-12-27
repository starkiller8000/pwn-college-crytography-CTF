import hashlib
import os

target = input("Enter prefix: ").strip()

i = 0
while True:
    data = os.urandom(32)
    h = hashlib.sha256(data).hexdigest()
    if h.startswith(target):
        print("FOUND COLLISION!")
        print("input hex =", data.hex())
        print("hash      =", h)
        break

    i += 1
    if i % 100000 == 0:
        print("Tried", i)