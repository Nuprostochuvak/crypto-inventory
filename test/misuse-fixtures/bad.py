import requests, hashlib, random, jwt
from Crypto.Cipher import AES
r = requests.get(url, verify=False)
c = AES.new(key, AES.MODE_ECB)
iv = b'\x00' * 16
dk = hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)
h = hashlib.sha1(password.encode()).hexdigest()
token = random.choice(alphabet)
claims = jwt.decode(tok, options={"verify_signature": False})
t = jwt.encode({"sub": 1}, "hardcoded", algorithm="HS256")
