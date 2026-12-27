from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

key_hex = "21c4c8f58762dd882108528074b219ec"
ciphertext_hex = "99d42305eda16a7bbc8409907ebf8486fc2d01b7ef748b1cfc2082c7f2e9809f173b0751680ba4f84016343579059fbafdf4ce78972adeb8ee1053d1a2ac6f51abaede993b0d7e99e59390e2c01b75ab"

key =  bytes.fromhex(key_hex)
ciphertext = bytes.fromhex(ciphertext_hex)

iv = ciphertext[:16]
ciphertext = ciphertext[16:]

cipher = AES.new(key, AES.MODE_CBC, iv)
flag_plain = unpad(cipher.decrypt(ciphertext), AES.block_size)

print(flag_plain.decode())