from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.strxor import strxor
# Code vẫn thế
msg_1_hex ="dc3fb0501da9c852b7fabb2d34d9c1bc69ad229798a54d6001508472eb692db4"
msg_1 = bytes.fromhex(msg_1_hex)

iv_1 = msg_1[:16]
print(f"IV_1: {iv_1}")
ct = msg_1[16:]

pt_1 = pad(b"sleep", AES.block_size)
print(f"PT_1: {pt_1}")
pt_2 = pad(b"flag!", AES.block_size)
print(f"PT_2: {pt_2}")

iv_2 = strxor(iv_1, strxor(pt_1, pt_2))

msg_2 = iv_2 + ct

print("TASK:", msg_2.hex())