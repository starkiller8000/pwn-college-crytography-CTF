from Crypto.PublicKey import RSA

key = RSA.generate(1024)


print(hex(key.e).encode('ascii'))

print(hex(key.n).encode('ascii'))

print(hex(key.d).encode('ascii'))
