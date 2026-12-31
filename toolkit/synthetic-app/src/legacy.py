from cryptography.hazmat.primitives.asymmetric import rsa
from Crypto.Cipher import AES
import requests

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
cipher = AES.new(b'0123456789abcdef', AES.MODE_ECB)
response = requests.get('https://service.example.test', verify=False)
next_key_exchange = 'ML-KEM-768'
